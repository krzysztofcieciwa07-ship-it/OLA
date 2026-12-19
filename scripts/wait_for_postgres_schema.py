#!/usr/bin/env python3
"""Wait for the dedicated API migration to make the PostgreSQL runtime schema ready.

This is a read-only deployment barrier for the worker. It never runs DDL and
never reads OLA_DATABASE_MIGRATION_URL; it validates the schema with the
restricted runtime database role before the worker starts.
"""
from __future__ import annotations

import sys
import time
from pathlib import Path
from collections.abc import Callable

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def wait_for_schema(
    verify: Callable[[], object],
    *,
    timeout_seconds: float = 300,
    poll_interval_seconds: float = 2,
) -> None:
    """Retry the read-only schema verifier until it passes or times out."""
    if timeout_seconds <= 0 or poll_interval_seconds <= 0:
        raise ValueError("timeout and poll interval must be positive")
    deadline = time.monotonic() + timeout_seconds
    while True:
        try:
            verify()
            return
        except Exception:
            if time.monotonic() >= deadline:
                raise RuntimeError(
                    "PostgreSQL runtime schema did not become ready before timeout"
                ) from None
            time.sleep(poll_interval_seconds)


def main() -> int:
    from sqlalchemy import create_engine

    from app.database import database_url_from_env, verify_postgres_schema

    url = database_url_from_env()
    if not url.startswith("postgresql+psycopg://"):
        raise SystemExit(
            "PostgreSQL runtime URL is required for the worker schema barrier"
        )
    engine = create_engine(url, pool_pre_ping=True)
    try:
        wait_for_schema(lambda: verify_postgres_schema(engine))
    finally:
        engine.dispose()
    print("OLA_POSTGRES_RUNTIME_SCHEMA=VERIFIED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
