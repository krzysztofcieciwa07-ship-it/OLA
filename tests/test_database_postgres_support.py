from types import SimpleNamespace

import pytest

from app import database


def test_database_url_supports_postgres_and_preserves_sqlite_fallback():
    resolver = getattr(database, "database_url_from_env", None)
    assert callable(resolver), "database URL resolver is missing"

    assert resolver({"OLA_DATABASE_URL": "postgresql://ola:secret@db:5432/ola"}) == (
        "postgresql+psycopg://ola:secret@db:5432/ola"
    )
    assert resolver({"DATABASE_URL": "postgres://ola:secret@db:5432/ola"}) == (
        "postgresql+psycopg://ola:secret@db:5432/ola"
    )
    assert resolver({"OLA_EG_DB_PATH": "/tmp/ola-test.db"}) == "sqlite:////tmp/ola-test.db"


def test_tenant_advisory_lock_key_is_stable_signed_64_bit_and_tenant_scoped():
    key_fn = getattr(database, "tenant_advisory_lock_key", None)
    assert callable(key_fn), "PostgreSQL tenant lock-key function is missing"

    first = key_fn("tenant-alpha")
    assert first == key_fn("tenant-alpha")
    assert first != key_fn("tenant-beta")
    assert -(2**63) <= first < 2**63


def test_postgres_write_transaction_acquires_tenant_advisory_xact_lock():
    begin = getattr(database, "begin_write_transaction", None)
    key_fn = getattr(database, "tenant_advisory_lock_key", None)
    assert callable(begin), "database transaction lock helper is missing"
    assert callable(key_fn), "PostgreSQL tenant lock-key function is missing"

    statements = []

    class FakeSession:
        bind = SimpleNamespace(dialect=SimpleNamespace(name="postgresql"))

        def get_bind(self):
            return self.bind

        def execute(self, statement, params=None):
            statements.append((str(statement), params))

    begin(FakeSession(), tenant_id="tenant-alpha")

    assert len(statements) == 1
    sql, params = statements[0]
    assert "pg_advisory_xact_lock" in sql
    assert params == {"lock_key": key_fn("tenant-alpha")}


def test_postgres_write_transaction_rejects_missing_tenant_lock_scope():
    begin = getattr(database, "begin_write_transaction", None)
    assert callable(begin), "database transaction lock helper is missing"

    class FakeSession:
        bind = SimpleNamespace(dialect=SimpleNamespace(name="postgresql"))

        def get_bind(self):
            return self.bind

        def execute(self, statement, params=None):
            raise AssertionError("must not acquire an unscoped PostgreSQL write transaction")

    with pytest.raises(ValueError, match="tenant_id"):
        begin(FakeSession())


def test_sqlite_write_transaction_keeps_begin_immediate():
    begin = database.begin_write_transaction
    executed = []

    class FakeConnection:
        def exec_driver_sql(self, statement):
            executed.append(statement)

    class FakeSession:
        bind = SimpleNamespace(dialect=SimpleNamespace(name="sqlite"))

        def get_bind(self):
            return self.bind

        def connection(self):
            return FakeConnection()

    begin(FakeSession(), tenant_id="tenant-alpha")
    assert executed == ["BEGIN IMMEDIATE"]


def test_postgres_runtime_schema_only_verifies_and_never_runs_ddl(monkeypatch):
    calls = []

    class FakeEngine:
        dialect = SimpleNamespace(name="postgresql")

    monkeypatch.setattr(database, "engine", FakeEngine())
    monkeypatch.setattr(
        database, "verify_postgres_schema",
        lambda target: calls.append(("verify", target)),
    )
    monkeypatch.setattr(
        database.Base.metadata, "create_all",
        lambda **kwargs: (_ for _ in ()).throw(AssertionError("runtime must not run DDL")),
    )

    database.prepare_runtime_schema()

    assert len(calls) == 1
    assert calls[0][0] == "verify"
    assert isinstance(calls[0][1], FakeEngine)


def test_human_gate_tenant_scope_uses_transaction_local_postgres_setting():
    calls = []
    tenant_id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"

    class FakeResult:
        def scalar_one_or_none(self):
            return None

    class FakeSession:
        bind = SimpleNamespace(dialect=SimpleNamespace(name="postgresql"))

        def get_bind(self):
            return self.bind

        def execute(self, statement, params=None):
            sql = str(statement)
            calls.append((sql, params))
            return FakeResult()

    database.set_human_gate_tenant_scope(FakeSession(), tenant_id)

    assert len(calls) == 2
    assert "current_setting('ola.human_gate_tenant_id'" in calls[0][0]
    sql, params = calls[1]
    assert "set_config('ola.human_gate_tenant_id'" in sql
    assert "true" in sql
    assert params == {"tenant_id": tenant_id}


def test_human_gate_tenant_scope_cannot_switch_tenant_inside_transaction():
    tenant_a = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    tenant_b = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
    calls = []

    class FakeResult:
        def scalar_one_or_none(self):
            return tenant_a

    class FakeSession:
        bind = SimpleNamespace(dialect=SimpleNamespace(name="postgresql"))

        def get_bind(self):
            return self.bind

        def execute(self, statement, params=None):
            sql = str(statement)
            calls.append((sql, params))
            return FakeResult()

    with pytest.raises(RuntimeError, match="cannot change within the same transaction"):
        database.set_human_gate_tenant_scope(FakeSession(), tenant_b)

    assert len(calls) == 1
    assert "current_setting('ola.human_gate_tenant_id'" in calls[0][0]
    assert all("set_config" not in sql for sql, _ in calls)


def test_human_gate_tenant_scope_allows_idempotent_scope_in_same_transaction():
    tenant = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    calls = []

    class FakeResult:
        def scalar_one_or_none(self):
            return tenant

    class FakeSession:
        bind = SimpleNamespace(dialect=SimpleNamespace(name="postgresql"))

        def get_bind(self):
            return self.bind

        def execute(self, statement, params=None):
            sql = str(statement)
            calls.append((sql, params))
            return FakeResult()

    database.set_human_gate_tenant_scope(FakeSession(), tenant)
    assert len(calls) == 2
    assert "set_config" in calls[1][0]


def test_human_gate_tenant_scope_rejects_noncanonical_tenant_ids():
    calls = []

    class FakeSession:
        bind = SimpleNamespace(dialect=SimpleNamespace(name="postgresql"))

        def get_bind(self):
            return self.bind

        def execute(self, statement, params=None):
            calls.append((statement, params))

    with pytest.raises(ValueError, match="canonical UUID"):
        database.set_human_gate_tenant_scope(FakeSession(), "not-a-tenant")
    assert calls == []


def test_human_gate_tenant_scope_is_noop_for_sqlite():
    class FakeSession:
        bind = SimpleNamespace(dialect=SimpleNamespace(name="sqlite"))

        def get_bind(self):
            return self.bind

        def execute(self, statement, params=None):
            raise AssertionError("SQLite must not attempt to configure PostgreSQL RLS")

    database.set_human_gate_tenant_scope(
        FakeSession(), "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
    )


def test_database_url_rejects_unsupported_dialects():
    with pytest.raises(ValueError, match="PostgreSQL/psycopg or SQLite"):
        database.database_url_from_env({"OLA_DATABASE_URL": "mysql://ola:secret@db/ola"})


def test_evidence_v5_preflight_cli_imports_from_outside_repository_without_database():
    import os
    import subprocess
    import sys
    import tempfile
    from pathlib import Path

    repository_root = Path(__file__).resolve().parents[1]
    script = repository_root / "scripts" / "preflight_postgres_evidence_v5.py"
    environment = os.environ.copy()
    for variable in (
        "OLA_DATABASE_PREFLIGHT_URL",
        "OLA_DATABASE_URL",
        "DATABASE_URL",
    ):
        environment.pop(variable, None)
    # A migration credential must never be accepted as the standalone
    # read-only preflight credential.
    environment["OLA_DATABASE_MIGRATION_URL"] = "postgresql+psycopg://must-not-be-used"

    with tempfile.TemporaryDirectory() as working_directory:
        result = subprocess.run(
            [sys.executable, str(script)],
            cwd=Path(working_directory),
            env=environment,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )

    assert result.returncode != 0
    assert "OLA_DATABASE_PREFLIGHT_URL is required" in result.stderr
    assert "ModuleNotFoundError" not in result.stderr
    script_source = script.read_text(encoding="utf-8")
    assert "connection.exec_driver_sql(\"SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY\")" in script_source
    assert "OLA_DATABASE_MIGRATION_URL" not in script_source



def test_evidence_v5_preflight_cli_reports_unknown_without_exposing_exception(monkeypatch, capsys):
    import importlib.util
    import json
    from contextlib import nullcontext
    from pathlib import Path

    repository_root = Path(__file__).resolve().parents[1]
    script_path = repository_root / "scripts" / "preflight_postgres_evidence_v5.py"
    spec = importlib.util.spec_from_file_location("ola_v5_preflight_cli_test", script_path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)

    monkeypatch.setenv(
        "OLA_DATABASE_PREFLIGHT_URL",
        "postgresql+psycopg://readonly:placeholder@localhost/ola_test",
    )

    class FakeConnection:
        def begin(self):
            return nullcontext()

        def exec_driver_sql(self, statement):
            assert statement == (
                "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"
            )

    class FakeEngine:
        disposed = False

        def connect(self):
            return nullcontext(FakeConnection())

        def dispose(self):
            self.disposed = True

    fake_engine = FakeEngine()
    monkeypatch.setattr(module, "create_engine", lambda *args, **kwargs: fake_engine)

    def fail_preflight(_connection):
        raise RuntimeError("sensitive connection detail must not be printed")

    monkeypatch.setattr(module, "preflight_postgres_evidence_v5_migration", fail_preflight)

    assert module.main() == 2
    payload = json.loads(capsys.readouterr().out)
    assert payload == {
        "read_only": True,
        "status": "UNKNOWN",
        "ready_for_operator_review": False,
        "mode_cache_mismatch": None,
        "blockers": ["preflight_query_failed"],
        "error_type": "RuntimeError",
    }
    assert fake_engine.disposed is True



def test_evidence_v5_preflight_cli_reports_unknown_when_engine_creation_fails(
    monkeypatch, capsys,
):
    import importlib.util
    import json
    from pathlib import Path

    repository_root = Path(__file__).resolve().parents[1]
    script_path = repository_root / "scripts" / "preflight_postgres_evidence_v5.py"
    spec = importlib.util.spec_from_file_location("ola_v5_preflight_engine_failure_test", script_path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)

    monkeypatch.setenv(
        "OLA_DATABASE_PREFLIGHT_URL",
        "postgresql+psycopg://readonly:placeholder@localhost/ola_test",
    )

    def fail_engine_creation(*_args, **_kwargs):
        raise RuntimeError("sensitive engine construction detail must not be printed")

    monkeypatch.setattr(module, "create_engine", fail_engine_creation)

    assert module.main() == 2
    payload = json.loads(capsys.readouterr().out)
    assert payload == {
        "read_only": True,
        "status": "UNKNOWN",
        "ready_for_operator_review": False,
        "mode_cache_mismatch": None,
        "blockers": ["preflight_query_failed"],
        "error_type": "RuntimeError",
    }



def test_evidence_v5_preflight_cli_reports_unknown_for_unsupported_database_url(
    monkeypatch, capsys,
):
    import importlib.util
    import json
    from pathlib import Path

    repository_root = Path(__file__).resolve().parents[1]
    script_path = repository_root / "scripts" / "preflight_postgres_evidence_v5.py"
    spec = importlib.util.spec_from_file_location("ola_v5_preflight_invalid_url_test", script_path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)

    monkeypatch.setenv("OLA_DATABASE_PREFLIGHT_URL", "mysql://readonly:placeholder@localhost/ola_test")

    assert module.main() == 2
    payload = json.loads(capsys.readouterr().out)
    assert payload == {
        "read_only": True,
        "status": "UNKNOWN",
        "ready_for_operator_review": False,
        "mode_cache_mismatch": None,
        "blockers": ["preflight_query_failed"],
        "error_type": "ValueError",
    }


def test_sqlite_upgrade_adds_signed_customer_report_columns_and_partial_indexes():
    from sqlalchemy import create_engine, inspect

    engine = create_engine("sqlite://")
    try:
        with engine.begin() as conn:
            conn.exec_driver_sql(
                "CREATE TABLE checkout_orders (id VARCHAR(36) PRIMARY KEY, payment_event_id VARCHAR(255))"
            )
            conn.exec_driver_sql(
                "CREATE TABLE api_keys (id VARCHAR(36) PRIMARY KEY, tenant_id VARCHAR(36), key_hash VARCHAR(64))"
            )
            conn.exec_driver_sql(
                "CREATE TABLE checkout_order_controls (id VARCHAR(36) PRIMARY KEY, order_id VARCHAR(36))"
            )
            conn.exec_driver_sql(
                "CREATE TABLE checkout_report_reviews (id VARCHAR(36) PRIMARY KEY, reviewer_id VARCHAR(36) NOT NULL)"
            )
            conn.exec_driver_sql(
                "CREATE TABLE stripe_events (event_id VARCHAR(255) PRIMARY KEY, task TEXT)"
            )
            conn.exec_driver_sql(
                "INSERT INTO stripe_events (event_id, task) VALUES ('evt-legacy', 'PRIVATE_TASK')"
            )
            conn.exec_driver_sql(
                "INSERT INTO checkout_orders (id, payment_event_id) VALUES ('order-1', 'evt-legacy')"
            )

        database._migrate_sqlite_private_order_tasks(engine)

        inspector = inspect(engine)
        report_columns = {c["name"] for c in inspector.get_columns("checkout_report_reviews")}
        assert {
            "signed_reviewer_principal_id",
            "signed_approval_envelope_json",
            "signed_approval_envelope_sha256",
            "signed_approval_id",
            "signed_operation_id",
            "nonce_ledger_id",
        }.issubset(report_columns)
        assert {
            "uq_checkout_report_reviews_signed_approval_id",
            "uq_checkout_report_reviews_signed_operation_id",
            "uq_checkout_report_reviews_nonce_ledger_id",
        }.issubset({i["name"] for i in inspector.get_indexes("checkout_report_reviews")})

        with engine.connect() as conn:
            migrated_task = conn.exec_driver_sql(
                "SELECT task FROM checkout_orders WHERE id = 'order-1'"
            ).scalar_one()
            cleared_task = conn.exec_driver_sql(
                "SELECT task FROM stripe_events WHERE event_id = 'evt-legacy'"
            ).scalar_one()
        assert migrated_task == "PRIVATE_TASK"
        assert cleared_task is None
    finally:
        engine.dispose()
