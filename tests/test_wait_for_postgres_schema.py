import pytest

from scripts import wait_for_postgres_schema as barrier


def test_wait_for_schema_retries_transient_failure_then_returns(monkeypatch):
    attempts = []

    def verify():
        attempts.append(1)
        if len(attempts) == 1:
            raise RuntimeError("migration still running")

    monkeypatch.setattr(barrier.time, "sleep", lambda _seconds: None)
    barrier.wait_for_schema(verify, timeout_seconds=5, poll_interval_seconds=0.01)
    assert len(attempts) == 2


def test_wait_for_schema_fails_closed_after_timeout(monkeypatch):
    clock = iter((0.0, 2.0))
    monkeypatch.setattr(barrier.time, "monotonic", lambda: next(clock))
    called = []

    def verify():
        called.append(True)
        raise RuntimeError("schema unavailable")

    with pytest.raises(
        RuntimeError,
        match="PostgreSQL runtime schema did not become ready before timeout",
    ):
        barrier.wait_for_schema(verify, timeout_seconds=1, poll_interval_seconds=0.01)
    assert called == [True]


@pytest.mark.parametrize(
    "timeout,poll",
    [(0, 1), (-1, 1), (1, 0), (1, -1)],
)
def test_wait_for_schema_rejects_non_positive_bounds(timeout, poll):
    with pytest.raises(ValueError, match="must be positive"):
        barrier.wait_for_schema(lambda: None, timeout_seconds=timeout, poll_interval_seconds=poll)
