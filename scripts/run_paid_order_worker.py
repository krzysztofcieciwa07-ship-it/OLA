#!/usr/bin/env python3
"""Run the durable paid-order outbox worker inside the OLA trust boundary.

The worker is intentionally single-attempt: QUEUED jobs execute once; a stale
RUNNING job is marked INTERRUPTED and never replayed automatically. A human
must reconcile any ambiguous result before a future, separately authorized run.
"""
import argparse
import logging
import os
from pathlib import Path
import sys
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sqlalchemy import or_, select, text

from app.database import SessionLocal, prepare_runtime_schema
from app.models import CheckoutExecutionJob
from app.paid_order_execution import execute_paid_order_job, PaidOrderExecutionRejected
from app.revolut_merchant import reconcile_pending_revolut_refunds

LOG = logging.getLogger("ola.paid-order-worker")


def pending_job_ids(*, now: int | None = None, stale_after_seconds: int = 900, limit: int = 20):
    current = int(time.time()) if now is None else int(now)
    stale_before = current - stale_after_seconds
    with SessionLocal() as db:
        if db.get_bind().dialect.name == "postgresql":
            rows = db.execute(
                text(
                    "SELECT job_id FROM ola_worker.pending_job_ids("
                    ":now, :stale_after_seconds, :limit)"
                ),
                {
                    "now": current,
                    "stale_after_seconds": stale_after_seconds,
                    "limit": limit,
                },
            ).all()
            return [str(row[0]) for row in rows]
        rows = db.scalars(
            select(CheckoutExecutionJob)
            .where(or_(
                CheckoutExecutionJob.status == "QUEUED",
                (CheckoutExecutionJob.status == "RUNNING") &
                ((CheckoutExecutionJob.started_at <= stale_before) | (CheckoutExecutionJob.started_at.is_(None))),
            ))
            .order_by(CheckoutExecutionJob.created_at.asc())
            .limit(limit)
        ).all()
        return [row.id for row in rows]


def run_once(*, now: int | None = None, stale_after_seconds: int = 900) -> int:
    job_ids = pending_job_ids(now=now, stale_after_seconds=stale_after_seconds)
    exit_code = 0
    for job_id in job_ids:
        try:
            result = execute_paid_order_job(job_id, now=now, stale_after_seconds=stale_after_seconds)
            status = result.get("status")
            LOG.info("job=%s status=%s run_id=%s", job_id, status, result.get("run_id"))
            if status in {"EXECUTED_BLOCKED", "FAILED", "INTERRUPTED", "BLOCKED"}:
                exit_code = 1
        except PaidOrderExecutionRejected as exc:
            LOG.warning("job=%s rejected status=%s reason=%s", job_id, exc.code, str(exc))
            exit_code = 1
        except Exception:
            LOG.exception("job=%s worker failure", job_id)
            exit_code = 1
    return exit_code


def run_refund_reconciliation_once() -> dict | None:
    """Reconcile missed payment webhooks and pending refunds without weakening fail-closed checks."""
    try:
        # Bound provider I/O so a slow refund backlog cannot starve the paid-order queue.
        result = reconcile_pending_revolut_refunds(limit=5)
    except Exception as exc:
        # Keep the worker alive; every Revolut order is independently revalidated
        # before approval/execution, so a failed poll cannot authorize execution.
        LOG.error(
            "Revolut refund reconciliation failed; code=%s; execution remains fail-closed",
            type(exc).__name__,
        )
        return None

    retry_required = result.get("retry_required", 0)
    scan_complete = result.get("scan_complete", True)
    discovery_backlog = result.get("discovery_backlog", 0)
    log = LOG.warning if retry_required or not scan_complete or discovery_backlog else LOG.info
    log(
        "Revolut payment/refund reconciliation checked=%s pending=%s finalized=%s "
        "discovered_payments=%s discovered_refunds=%s discovered_terminal=%s "
        "discovery_backlog=%s scan_complete=%s scan_requests=%s retry_required=%s",
        result.get("checked", 0), result.get("pending", 0),
        result.get("finalized", 0), result.get("discovered_payments", 0),
        result.get("discovered_refunds", 0),
        result.get("discovered_terminal_payments", 0), discovery_backlog,
        scan_complete, result.get("scan_requests", 0), retry_required,
    )
    return result


def run_refund_reconciliation_loop(interval_seconds: int, stop_event) -> None:
    """Run refund reconciliation independently of potentially long NINA executions."""
    if interval_seconds < 60:
        raise ValueError("refund reconciliation interval must be >=60s")
    while not stop_event.is_set():
        run_refund_reconciliation_once()
        if stop_event.wait(interval_seconds):
            break


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--once", action="store_true", help="process the current batch and exit")
    parser.add_argument("--poll-seconds", type=float, default=float(os.getenv("OLA_EXECUTION_WORKER_POLL_SECONDS", "5")))
    parser.add_argument("--stale-after-seconds", type=int, default=int(os.getenv("OLA_EXECUTION_WORKER_STALE_SECONDS", "900")))
    parser.add_argument(
        "--refund-reconcile-interval-seconds",
        type=int,
        default=int(os.getenv("OLA_REVOLUT_REFUND_RECONCILE_INTERVAL_SECONDS", "600")),
        help="poll pending Revolut refunds every N seconds (minimum 60)",
    )
    args = parser.parse_args()
    if args.poll_seconds < 1 or args.stale_after_seconds < 60 or args.refund_reconcile_interval_seconds < 60:
        parser.error("poll interval must be >=1s; stale timeout and refund reconciliation interval must be >=60s")

    logging.basicConfig(level=os.getenv("OLA_LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(message)s")
    prepare_runtime_schema()
    LOG.info(
        "paid-order worker started; poll=%ss stale_after=%ss refund_reconcile_interval=%ss",
        args.poll_seconds, args.stale_after_seconds, args.refund_reconcile_interval_seconds,
    )
    if args.once:
        refund_result = run_refund_reconciliation_once()
        batch_exit_code = run_once(stale_after_seconds=args.stale_after_seconds)
        if (
            refund_result is None
            or refund_result.get("retry_required", 0) > 0
            or refund_result.get("scan_complete", True) is not True
            or refund_result.get("discovery_backlog", 0) > 0
        ):
            return 1
        return batch_exit_code

    stop_event = threading.Event()
    refund_thread = threading.Thread(
        target=run_refund_reconciliation_loop,
        args=(args.refund_reconcile_interval_seconds, stop_event),
        name="revolut-refund-reconciler",
        daemon=True,
    )
    refund_thread.start()
    try:
        while True:
            run_once(stale_after_seconds=args.stale_after_seconds)
            time.sleep(args.poll_seconds)
    except KeyboardInterrupt:
        stop_event.set()
        raise


if __name__ == "__main__":
    raise SystemExit(main())
