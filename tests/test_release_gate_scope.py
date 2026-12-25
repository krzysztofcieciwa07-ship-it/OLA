"""Path-scope tests for the paid-order PostgreSQL release gate."""

import unittest

from scripts.release_gate_scope import requires_paid_order_postgres_contract


class PaidOrderPostgresScopeTest(unittest.TestCase):
    def test_release_pipeline_only_change_does_not_require_postgres_contract(self):
        changed = (
            "Dockerfile",
            ".github/workflows/final-production-gate.yml",
            "scripts/release_gate_scope.py",
            "tests/test_release_source_binding.py",
            "tests/test_release_gate_scope.py",
        )
        self.assertFalse(requires_paid_order_postgres_contract(changed))

    def test_application_changes_require_postgres_contract(self):
        self.assertTrue(requires_paid_order_postgres_contract(("app/checkout.py",)))

    def test_database_and_dependency_contract_files_require_postgres_contract(self):
        changed = (
            "scripts/migrate_postgres.py",
            "tests/test_database_postgres_support.py",
            "tests/test_postgres_integration.py",
            "requirements.txt",
            "requirements-contracts.txt",
            "pyproject.toml",
            ".github/workflows/paid-order-postgres.yml",
            "migrations/0001_paid_order.sql",
            "alembic/versions/20261217_refunds.py",
        )
        self.assertTrue(requires_paid_order_postgres_contract(changed))

    def test_payment_worker_and_refund_provider_paths_require_postgres_contract(self):
        changed = (
            "scripts/run_paid_order_worker.py",
            "tests/test_revolut_webhook.py",
            "tests/test_refund_finalization.py",
            "tests/test_checkout.py",
        )
        self.assertTrue(requires_paid_order_postgres_contract(changed))

    def test_unrelated_documentation_does_not_require_postgres_contract(self):
        self.assertFalse(
            requires_paid_order_postgres_contract(
                ("README.md", "docs/operations/DEPLOYMENT.md")
            )
        )

    def test_empty_or_malformed_inventory_fails_closed(self):
        self.assertTrue(requires_paid_order_postgres_contract(()))
        self.assertTrue(requires_paid_order_postgres_contract(("",)))


if __name__ == "__main__":
    unittest.main()
