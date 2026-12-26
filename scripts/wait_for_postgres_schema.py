#!/usr/bin/env python3
"""Wait for the migrated PostgreSQL runtime schema; fail closed on timeout."""
import os
from pathlib import Path
import sys
import time

# Railway worker pre-deploy has a 330-second platform timeout. Leave 30 seconds
# of headroom while allowing the API's additive migrations to finish first.
DEFAULT_SCHEMA_WAIT_TIMEOUT_SECONDS = 300.0

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def wait_for_schema(
    verify,
    *,
    timeout_seconds=DEFAULT_SCHEMA_WAIT_TIMEOUT_SECONDS,
    poll_interval_seconds=2.0,
):
    """Retry a read-only verifier until it succeeds or the bounded deadline expires."""
    if timeout_seconds <= 0 or poll_interval_seconds <= 0:
        raise ValueError("timeout_seconds and poll_interval_seconds must be positive")
    deadline = time.monotonic() + timeout_seconds
    last_error = None
    while True:
        try:
            verify()
            return
        except Exception as exc:
            last_error = exc
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RuntimeError(
                "PostgreSQL runtime schema did not become ready before timeout"
            ) from last_error
        time.sleep(min(poll_interval_seconds, remaining))


def main():
    from sqlalchemy import create_engine
    from app.database import (
        database_url_from_env,
        verify_postgres_human_gate_schema,
        verify_postgres_schema,
    )
    raw_url = os.getenv("OLA_DATABASE_URL") or os.getenv("DATABASE_URL")
    if not raw_url:
        raise SystemExit("OLA_DATABASE_URL is required for the PostgreSQL schema barrier")
    url = database_url_from_env({"OLA_DATABASE_URL": raw_url})
    if not url.startswith("postgresql+psycopg://"):
        raise SystemExit("PostgreSQL schema barrier requires PostgreSQL with Psycopg 3")
    try:
        timeout = float(os.getenv(
            "OLA_SCHEMA_WAIT_TIMEOUT_SECONDS",
            str(DEFAULT_SCHEMA_WAIT_TIMEOUT_SECONDS),
        ))
        poll = float(os.getenv("OLA_SCHEMA_WAIT_POLL_SECONDS", "2"))
    except ValueError as exc:
        raise SystemExit("PostgreSQL schema barrier timeout settings must be numeric") from exc
    engine = create_engine(url, pool_pre_ping=True, connect_args={"connect_timeout": 5})
    try:
        def verify():
            verify_postgres_schema(engine)
            verify_postgres_human_gate_schema(engine)
        wait_for_schema(verify, timeout_seconds=timeout, poll_interval_seconds=poll)
    finally:
        engine.dispose()
    print("OLA_POSTGRES_RUNTIME_SCHEMA=READY")


if __name__ == "__main__":
    main()
