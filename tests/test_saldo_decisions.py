from app.saldo_decisions import build_finance_decision_support


def _summary(*, freshness="FRESH", monthly_periods=("2026-09", "2026-10", "2026-11"), cash_minor=1_000_000):
    monthly = []
    for period in monthly_periods:
        monthly.append({
            "period": period,
            "scope": "business",
            "currency": "EUR",
            "income_minor": 10_000,
            "expense_minor": 50_000,
            "transfer_minor": 0,
            "count": 12,
        })
    return {
        "as_of": "2026-12-10T12:00:00+00:00",
        "total_records": 36,
        "totals": {
            "business": {
                "EUR": {
                    "income_minor": 30_000,
                    "expense_minor": 150_000,
                    "transfer_minor": 0,
                    "count": 36,
                }
            }
        },
        "monthly_window_days": 400,
        "monthly_totals": monthly,
        "bank_balances": {
            "provider": "gocardless",
            "connected_accounts": 1,
            "accounts_with_balances": 1,
            "accounts_without_balances": 0,
            "snapshot_age_hours": 1,
            "balances": {
                "business": {
                    "EUR": {
                        "balance_minor": cash_minor,
                        "accounts_count": 1,
                        "stale_accounts": 0 if freshness == "FRESH" else 1,
                        "age_hours": 1 if freshness == "FRESH" else 50,
                    }
                }
            },
        },
        "assurance": {
            "overall_status": "UNRECONCILED",
            "verified": False,
            "checks": {
                "complete_server_side_aggregation": "PASS",
                "scope_and_currency_separation": "PASS",
                "bank_balance_freshness": freshness,
                "sync_integrity": "PASS",
                "full_statement_reconciliation": "NOT_ESTABLISHED",
            },
        },
        "sync": {"runs_count": 3, "latest": {"status": "succeeded"}},
    }


def test_three_closed_months_produce_only_an_indicative_runway():
    result = build_finance_decision_support(_summary())
    eur = result["business"]["EUR"]

    assert result["status"] == "REVIEW_REQUIRED"
    assert result["verified"] is False
    assert eur["cash_balance_minor"] == 1_000_000
    assert eur["average_monthly_net_burn_minor"] == 40_000
    assert eur["runway"]["status"] == "INDICATIVE_NOT_VERIFIED"
    assert eur["runway"]["months_x100"] == 2500
    assert "RECONCILE_FULL_STATEMENTS" in result["next_actions"]


def test_stale_bank_balance_blocks_runway_calculation():
    result = build_finance_decision_support(_summary(freshness="STALE"))
    eur = result["business"]["EUR"]

    assert eur["runway"]["status"] == "BLOCKED_STALE_CASH"
    assert eur["runway"]["months_x100"] is None
    assert result["verified"] is False


def test_missing_closed_month_does_not_assume_zero_activity():
    result = build_finance_decision_support(_summary(monthly_periods=("2026-09", "2026-11")))
    eur = result["business"]["EUR"]

    assert eur["monthly_coverage"]["status"] == "INSUFFICIENT"
    assert eur["runway"]["status"] == "BLOCKED_INSUFFICIENT_HISTORY"
    assert eur["average_monthly_net_burn_minor"] is None


def test_no_bank_data_does_not_create_cash_or_runway():
    summary = _summary(freshness="NOT_CONNECTED")
    summary["bank_balances"] = {
        "provider": "gocardless",
        "connected_accounts": 0,
        "accounts_with_balances": 0,
        "accounts_without_balances": 0,
        "snapshot_age_hours": None,
        "balances": {},
    }
    summary["assurance"]["checks"]["bank_balance_freshness"] = "NOT_CONNECTED"

    result = build_finance_decision_support(summary)
    eur = result["business"]["EUR"]

    assert eur["cash_balance_minor"] is None
    assert eur["runway"]["status"] == "BLOCKED_NO_BANK_BALANCE"
    assert result["status"] == "REVIEW_REQUIRED"


def test_monthly_period_in_current_incomplete_month_is_not_used():
    result = build_finance_decision_support(
        _summary(monthly_periods=("2026-09", "2026-10", "2026-11", "2026-12"))
    )
    eur = result["business"]["EUR"]

    assert eur["monthly_coverage"]["periods"] == ["2026-09", "2026-10", "2026-11"]
    assert eur["runway"]["months_x100"] == 2500



def test_sync_warning_blocks_runway_even_when_cash_and_history_are_present():
    summary = _summary()
    summary["assurance"]["checks"]["sync_integrity"] = "WARN"
    result = build_finance_decision_support(summary)

    assert result["business"]["EUR"]["runway"]["status"] == "BLOCKED_SYNC_UNVERIFIED"
    assert result["business"]["EUR"]["runway"]["months_x100"] is None


def test_connected_bank_without_any_balance_is_not_treated_as_cash():
    summary = _summary()
    summary["bank_balances"]["accounts_with_balances"] = 0
    summary["bank_balances"]["accounts_without_balances"] = 1
    summary["bank_balances"]["balances"] = {}
    summary["assurance"]["checks"]["bank_balance_freshness"] = "NO_BALANCE_DATA"
    result = build_finance_decision_support(summary)

    assert result["business"]["EUR"]["cash_balance_minor"] is None
    assert result["business"]["EUR"]["runway"]["status"] == "BLOCKED_NO_BANK_BALANCE"
