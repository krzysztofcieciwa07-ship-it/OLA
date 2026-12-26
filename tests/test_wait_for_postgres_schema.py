from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = ROOT / "scripts" / "wait_for_postgres_schema.py"


def load_barrier():
    assert SCRIPT_PATH.is_file(), "worker PostgreSQL schema barrier script is missing"
    from scripts import wait_for_postgres_schema as barrier
    return barrier


def test_wait_for_schema_retries_transient_failure_then_returns(monkeypatch):
    barrier = load_barrier()
    attempts = []

    def verify():
        attempts.append(1)
        if len(attempts) == 1:
            raise RuntimeError("migration still running")

    monkeypatch.setattr(barrier.time, "sleep", lambda _seconds: None)
    barrier.wait_for_schema(verify, timeout_seconds=5, poll_interval_seconds=0.01)
    assert len(attempts) == 2


def test_wait_for_schema_fails_closed_after_timeout(monkeypatch):
    barrier = load_barrier()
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

def test_wait_for_schema_allows_migrations_that_take_longer_than_two_minutes(monkeypatch):
    """Worker pre-deploy wait must outlast the observed 140-second staging migration."""
    barrier = load_barrier()
    assert barrier.DEFAULT_SCHEMA_WAIT_TIMEOUT_SECONDS == 300.0
    clock = [0.0]
    attempts = [0]

    monkeypatch.setattr(barrier.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(
        barrier.time,
        "sleep",
        lambda seconds: clock.__setitem__(0, clock[0] + seconds),
    )

    def verify():
        attempts[0] += 1
        if clock[0] < 180.0:
            raise RuntimeError("API migration still running")

    barrier.wait_for_schema(verify)
    assert clock[0] >= 180.0
    assert clock[0] < 300.0
    assert attempts[0] > 60

def test_wait_for_schema_rejects_non_positive_bounds(timeout, poll):
    barrier = load_barrier()
    with pytest.raises(ValueError, match="must be positive"):
        barrier.wait_for_schema(verify=lambda: None, timeout_seconds=timeout, poll_interval_seconds=poll)
