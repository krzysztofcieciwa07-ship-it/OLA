import logging

import pytest

from scripts import run_paid_order_worker as worker


def test_refund_reconciliation_runs_once_with_bounded_batch(monkeypatch, caplog):
    calls = []
    result = {
        "status": "COMPLETED",
        "checked": 3,
        "pending": 1,
        "finalized": 1,
        "retry_required": 1,
        "results": [],
    }

    def fake_reconcile(*, limit):
        calls.append(limit)
        return result

    monkeypatch.setattr(worker, "reconcile_pending_revolut_refunds", fake_reconcile)
    with caplog.at_level(logging.INFO, logger="ola.paid-order-worker"):
        actual = worker.run_refund_reconciliation_once()

    assert actual == result
    assert calls == [5]
    assert "checked=3 pending=1 finalized=1 retry_required=1" in caplog.text


def test_refund_reconciliation_error_does_not_log_provider_error_text(monkeypatch, caplog):
    def fail_reconcile(*, limit):
        raise RuntimeError("sensitive provider response body")

    monkeypatch.setattr(worker, "reconcile_pending_revolut_refunds", fail_reconcile)
    with caplog.at_level(logging.ERROR, logger="ola.paid-order-worker"):
        assert worker.run_refund_reconciliation_once() is None

    assert "RuntimeError" in caplog.text
    assert "sensitive provider response body" not in caplog.text


@pytest.mark.parametrize(
    ("last_run", "now", "interval", "expected"),
    [
        (None, 100.0, 600, True),
        (100.0, 699.9, 600, False),
        (100.0, 700.0, 600, True),
        (100.0, 901.0, 600, True),
    ],
)
def test_refund_reconciliation_schedule_uses_interval(last_run, now, interval, expected):
    assert worker.refund_reconciliation_due(last_run, now, interval) is expected



def test_one_shot_worker_reconciles_before_processing_jobs(monkeypatch):
    import sys

    events = []
    monkeypatch.setattr(sys, "argv", ["run_paid_order_worker.py", "--once"])
    monkeypatch.setattr(worker, "prepare_runtime_schema", lambda: None)
    monkeypatch.setattr(
        worker, "run_refund_reconciliation_once",
        lambda: events.append("refunds") or {"retry_required": 0},
    )
    monkeypatch.setattr(
        worker, "run_once",
        lambda **kwargs: events.append("jobs") or 0,
    )

    assert worker.main() == 0
    assert events == ["refunds", "jobs"]


def test_one_shot_worker_returns_failure_when_refund_reconciliation_needs_retry(monkeypatch):
    import sys

    monkeypatch.setattr(sys, "argv", ["run_paid_order_worker.py", "--once"])
    monkeypatch.setattr(worker, "prepare_runtime_schema", lambda: None)
    monkeypatch.setattr(
        worker, "run_refund_reconciliation_once",
        lambda: {"retry_required": 1},
    )
    monkeypatch.setattr(worker, "run_once", lambda **kwargs: 0)

    assert worker.main() == 1
