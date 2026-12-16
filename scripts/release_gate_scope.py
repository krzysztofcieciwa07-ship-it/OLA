"""Scope-aware requirement for the paid-order PostgreSQL CI contract.

The contract is required whenever a change can affect OLA application behavior,
database persistence, migrations, payments, or the contract workflow itself.
Unknown/manual release events are intentionally handled as REQUIRED by the
calling workflow, not classified here.
"""

from __future__ import annotations

import re
import sys
from collections.abc import Iterable
from pathlib import Path

ALWAYS_REQUIRED = {
    ".github/workflows/paid-order-postgres.yml",
    "requirements.txt",
    "requirements-contracts.txt",
    "pyproject.toml",
    "poetry.lock",
    "uv.lock",
}
RELEVANT_SCRIPT_OR_TEST = re.compile(
    r"(postgres|database|paid[_-]?order|payment|refund|migration|checkout)",
    re.IGNORECASE,
)
MIGRATION_DIRECTORY = re.compile(r"(^|/)(migrations?|alembic)(/|$)", re.IGNORECASE)


def _normalize_path(value: str) -> str:
    path = value.strip().replace("\\", "/")
    while path.startswith("./"):
        path = path[2:]
    return path


def requires_paid_order_postgres_contract(changed_paths: Iterable[str]) -> bool:
    """Return whether changed paths require an exact-SHA PostgreSQL contract run."""
    paths = [_normalize_path(str(raw)) for raw in changed_paths]
    if not paths or any(not path for path in paths):
        # Empty or malformed inventories cannot justify skipping a release gate.
        return True

    for path in paths:
        if path in ALWAYS_REQUIRED:
            return True
        if path.startswith("app/"):
            return True
        if MIGRATION_DIRECTORY.search(path) or path.lower().endswith(".sql"):
            return True
        if path.startswith("scripts/") and RELEVANT_SCRIPT_OR_TEST.search(path):
            return True
        if path.startswith("tests/") and RELEVANT_SCRIPT_OR_TEST.search(path):
            return True
    return False


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: python scripts/release_gate_scope.py <changed-files>", file=sys.stderr)
        return 2
    path = Path(sys.argv[1])
    if not path.is_file():
        print("changed-files inventory is unavailable", file=sys.stderr)
        return 2
    changed = path.read_text(encoding="utf-8").splitlines()
    print("REQUIRED" if requires_paid_order_postgres_contract(changed) else "NOT_APPLICABLE")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
