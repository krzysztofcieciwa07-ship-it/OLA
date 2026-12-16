"""Scope-aware requirement for the paid-order PostgreSQL CI contract."""

from collections.abc import Iterable


def requires_paid_order_postgres_contract(changed_paths: Iterable[str]) -> bool:
    """Return whether a change can affect payment/database contracts."""
    # Intentionally conservative initial implementation; focused tests define
    # the exact path boundary before this function is wired into release CI.
    return True
