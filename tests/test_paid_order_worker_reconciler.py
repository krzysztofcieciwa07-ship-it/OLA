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
        "scan_complete": True,
        "scan_requests": 2,
        "discovered": 1,
        "discovered_payments": 1,
        "discovered_refunds": 0,
        "discovery_backlog": 0,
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
    assert "checked=3 pending=1 finalized=1" in caplog.text
    assert "discovered_payments=1" in caplog.text
    assert "discovered_refunds=0" in caplog.text
    assert "scan_complete=True" in caplog.text
    assert "retry_required=1" in caplog.text


def test_refund_reconciliation_error_does_not_log_provider_error_text(monkeypatch, caplog):
    def fail_reconcile(*, limit):
        raise RuntimeError("sensitive provider response body")

    monkeypatch.setattr(worker, "reconcile_pending_revolut_refunds", fail_reconcile)
    with caplog.at_level(logging.ERROR, logger="ola.paid-order-worker"):
        assert worker.run_refund_reconciliation_once() is None

    assert "RuntimeError" in caplog.text
    assert "sensitive provider response body" not in caplog.text


def test_background_reconciler_runs_immediately_then_waits_for_interval(monkeypatch):
    calls = []

    class StopAfterOneWait:
        def __init__(self):
            self.waits = []
            self.stopped = False

        def is_set(self):
            return self.stopped

        def wait(self, timeout):
            self.waits.append(timeout)
            self.stopped = True
            return True

    stop_event = StopAfterOneWait()
    monkeypatch.setattr(
        worker, "run_refund_reconciliation_once",
        lambda: calls.append("reconciled"),
    )

    worker.run_refund_reconciliation_loop(600, stop_event)

    assert calls == ["reconciled"]
    assert stop_event.waits == [600]


def test_background_reconciler_rejects_too_short_interval():
    with pytest.raises(ValueError, match=">=60s"):
        worker.run_refund_reconciliation_loop(59, object())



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



def test_one_shot_worker_fails_when_refund_discovery_is_incomplete(monkeypatch):
    import sys

    monkeypatch.setattr(sys, "argv", ["run_paid_order_worker.py", "--once"])
    monkeypatch.setattr(worker, "prepare_runtime_schema", lambda: None)
    monkeypatch.setattr(
        worker, "run_refund_reconciliation_once",
        lambda: {"retry_required": 0, "scan_complete": False, "discovery_backlog": 0},
    )
    monkeypatch.setattr(worker, "run_once", lambda **kwargs: 0)

    assert worker.main() == 1


def test_one_shot_worker_fails_when_refund_discovery_backlog_remains(monkeypatch):
    import sys

    monkeypatch.setattr(sys, "argv", ["run_paid_order_worker.py", "--once"])
    monkeypatch.setattr(worker, "prepare_runtime_schema", lambda: None)
    monkeypatch.setattr(
        worker, "run_refund_reconciliation_once",
        lambda: {"retry_required": 0, "scan_complete": True, "discovery_backlog": 3},
    )
    monkeypatch.setattr(worker, "run_once", lambda **kwargs: 0)

    assert worker.main() == 1
