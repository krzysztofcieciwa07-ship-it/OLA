from types import SimpleNamespace

import pytest


def test_postgres_worker_queue_uses_worker_only_function(monkeypatch):
    from scripts import run_paid_order_worker

    calls = []

    class Result:
        def all(self):
            return [("job-a",), ("job-b",)]

    class FakeSession:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def get_bind(self):
            return SimpleNamespace(dialect=SimpleNamespace(name="postgresql"))

        def execute(self, statement, params):
            calls.append((str(statement), params))
            return Result()

    monkeypatch.setattr(run_paid_order_worker, "SessionLocal", FakeSession)
    assert run_paid_order_worker.pending_job_ids(
        now=10_000, stale_after_seconds=900, limit=20
    ) == ["job-a", "job-b"]
    assert "ola_worker.pending_job_ids" in calls[0][0]
    assert calls[0][1] == {
        "now": 10_000,
        "stale_after_seconds": 900,
        "limit": 20,
    }


def test_worker_job_tenant_resolver_uses_narrow_postgres_function(monkeypatch):
    from app import paid_order_execution

    class Result:
        def scalar_one_or_none(self):
            return "tenant-a"

    class FakeSession:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def get_bind(self):
            return SimpleNamespace(dialect=SimpleNamespace(name="postgresql"))

        def execute(self, statement, params):
            assert "ola_worker.resolve_job_tenant" in str(statement)
            assert params == {"job_id": "job-a"}
            return Result()

    monkeypatch.setattr(paid_order_execution, "SessionLocal", FakeSession)
    assert paid_order_execution._resolve_job_tenant("job-a") == "tenant-a"


def test_worker_migration_rejects_invalid_worker_role_before_database_access():
    from app.worker_isolation import migrate_worker_queue_capabilities

    class FakeBind:
        dialect = SimpleNamespace(name="postgresql")

        def begin(self):
            raise AssertionError("invalid role names must fail before SQL")

    with pytest.raises(ValueError, match="distinct valid"):
        migrate_worker_queue_capabilities(
            FakeBind(), runtime_role="ola_runtime", worker_role="bad-role"
        )
