from types import SimpleNamespace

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


def test_current_tenant_context_is_scoped_and_resettable():
    from app.tenant_context import (
        current_tenant_id,
        reset_current_tenant,
        set_current_tenant,
    )

    assert current_tenant_id() is None
    token = set_current_tenant("tenant-authenticated")
    assert current_tenant_id() == "tenant-authenticated"
    reset_current_tenant(token)
    assert current_tenant_id() is None


def test_apply_tenant_context_sets_only_transaction_local_signed_values():
    from app.tenant_context import apply_tenant_context

    statements = []

    class Result:
        def one(self):
            return (123456, "ola_runtime")

    class FakeSession:
        def get_bind(self):
            from types import SimpleNamespace
            return SimpleNamespace(dialect=SimpleNamespace(name="postgresql"))

        def execute(self, statement, params=None):
            statements.append((str(statement), params))
            return Result() if "txid_current()" in str(statement) else Result()

    env = {
        "OLA_TENANT_CONTEXT_SECRET": "test-tenant-context-secret-value-32-bytes",
        "OLA_TENANT_CONTEXT_KEY_ID": "test-k1",
    }
    db = FakeSession()
    assert apply_tenant_context(db, "tenant-a", environ=env) == "tenant-a"
    assert len(statements) == 2
    assert "txid_current()" in statements[0][0]
    assert "set_config('ola.tenant_id'" in statements[1][0]
    assert "set_config('ola.tenant_sig'" in statements[1][0]
    assert statements[1][1]["tenant_id"] == "tenant-a"
    assert statements[1][1]["transaction_id"] == "123456"
    assert len(statements[1][1]["signature"]) == 64


def test_apply_tenant_context_fails_closed_when_secret_is_missing():
    from app.tenant_context import apply_tenant_context
    from types import SimpleNamespace

    class FakeSession:
        def get_bind(self):
            return SimpleNamespace(dialect=SimpleNamespace(name="postgresql"))

        def execute(self, statement, params=None):
            class Result:
                def one(self):
                    return (123456, "ola_runtime")
            return Result()

    with pytest.raises(ValueError, match="32 bytes"):
        apply_tenant_context(
            FakeSession(), "tenant-a",
            environ={"OLA_TENANT_CONTEXT_SECRET": "", "OLA_TENANT_CONTEXT_KEY_ID": "test-k1"},
        )


def test_python_hmac_material_matches_postgres_length_prefix_contract():
    from app.tenant_context import _validated_material

    payload, secret = _validated_material(
        tenant_id="tenant-a",
        transaction_id=123456,
        session_user="ola_runtime",
        key_id="test-k1",
        secret=b"tenant-context-test-secret-0123456789-abcdefghijkl",
    )
    assert secret == b"tenant-context-test-secret-0123456789-abcdefghijkl"
    assert payload == (
        b"OLA-POSTGRES-TENANT-CONTEXT-V1\n"
        b"7:test-k1"
        b"8:tenant-a"
        b"6:123456"
        b"11:ola_runtime"
    )


def test_tenant_isolation_migration_rejects_bad_secret_before_database_access():
    from types import SimpleNamespace
    from app.tenant_isolation import migrate_signed_tenant_context

    class FakeBind:
        dialect = SimpleNamespace(name="postgresql")

        def begin(self):
            raise AssertionError("invalid secret must be rejected before opening a transaction")

    with pytest.raises(ValueError, match="32 bytes"):
        migrate_signed_tenant_context(FakeBind(), secret=b"short", key_id="test-k1")


def test_api_key_role_check_uses_narrow_postgres_function():
    from types import SimpleNamespace
    from app.tenant_isolation import api_key_has_role

    calls = []

    class Result:
        def scalar_one(self):
            return True

    class FakeSession:
        def get_bind(self):
            return SimpleNamespace(dialect=SimpleNamespace(name="postgresql"))

        def execute(self, statement, params):
            calls.append((str(statement), params))
            return Result()

    db = FakeSession()
    assert api_key_has_role(
        db, key_id="key-1", tenant_id="tenant-a", role="execution_approver"
    )
    assert "ola_auth.api_key_identity_matches" in calls[0][0]
    assert calls[0][1] == {
        "key_id": "key-1",
        "tenant_id": "tenant-a",
        "role": "execution_approver",
    }


def test_api_key_role_check_fails_closed_for_invalid_identity():
    from app.tenant_isolation import api_key_has_role

    class FakeSession:
        def get_bind(self):
            raise AssertionError("invalid identity must not query the database")

    assert not api_key_has_role(
        FakeSession(), key_id="", tenant_id="tenant-a", role="tenant"
    )


def test_api_key_role_check_keeps_sqlite_model_lookup():
    from types import SimpleNamespace
    from app.tenant_isolation import api_key_has_role

    row = SimpleNamespace(tenant_id="tenant-a", role="report_reviewer")

    class FakeSession:
        def get_bind(self):
            return SimpleNamespace(dialect=SimpleNamespace(name="sqlite"))

        def get(self, model, key_id):
            return row if key_id == "key-1" else None

    db = FakeSession()
    assert api_key_has_role(
        db, key_id="key-1", tenant_id="tenant-a", role="report_reviewer"
    )
    assert not api_key_has_role(
        db, key_id="key-1", tenant_id="tenant-b", role="report_reviewer"
    )


def test_tenant_context_scope_restores_previous_value_after_exception():
    from app.tenant_context import current_tenant_id, set_current_tenant, tenant_context_scope

    outer = set_current_tenant("tenant-outer")
    try:
        with pytest.raises(RuntimeError):
            with tenant_context_scope("tenant-inner"):
                assert current_tenant_id() == "tenant-inner"
                raise RuntimeError("forced exit")
        assert current_tenant_id() == "tenant-outer"
    finally:
        from app.tenant_context import reset_current_tenant
        reset_current_tenant(outer)


def test_tenant_rls_migration_refuses_non_postgres_before_mutation():
    from app.tenant_rls import migrate_tenant_wide_rls

    class FakeBind:
        dialect = SimpleNamespace(name="sqlite")

        def begin(self):
            raise AssertionError("non-PostgreSQL migration must not open a transaction")

    with pytest.raises(RuntimeError, match="requires PostgreSQL"):
        migrate_tenant_wide_rls(
            FakeBind(),
            secret=b"x" * 32,
            key_id="test-key",
        )
