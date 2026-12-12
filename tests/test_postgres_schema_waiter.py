from scripts.wait_for_postgres_schema import wait_for_schema


def test_wait_for_schema_retries_until_runtime_verifier_passes():
    attempts = 0

    def verify():
        nonlocal attempts
        attempts += 1
        if attempts < 3:
            raise RuntimeError("schema migration is still running")

    wait_for_schema(verify, timeout_seconds=1, poll_interval_seconds=0)
    assert attempts == 3


def test_wait_for_schema_fails_closed_after_timeout(monkeypatch):
    from scripts import wait_for_postgres_schema

    times = iter([0.0, 0.0, 2.0])
    monkeypatch.setattr(wait_for_postgres_schema.time, "monotonic", lambda: next(times))
    monkeypatch.setattr(wait_for_postgres_schema.time, "sleep", lambda _seconds: None)

    def verify():
        raise RuntimeError("not ready")

    try:
        wait_for_schema(verify, timeout_seconds=1, poll_interval_seconds=0)
    except RuntimeError as exc:
        assert str(exc) == "PostgreSQL runtime schema did not become ready before timeout"
    else:
        raise AssertionError("wait_for_schema must fail closed on timeout")
