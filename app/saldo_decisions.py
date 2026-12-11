"""Deterministic, conservative decision-support calculations for Saldo data.

This module never claims that data is reconciled. It provides bounded indicators
and explicit blockers; it does not initiate transfers, payments, or accounting
mutations.
"""
from __future__ import annotations

import re
from typing import Any


def _previous_closed_months(as_of: str, count: int = 3) -> list[str]:
    if not isinstance(as_of, str) or len(as_of) > 80:
        raise ValueError("finance snapshot timestamp is invalid")
    try:
        from datetime import datetime
        parsed = datetime.fromisoformat(as_of.replace("Z", "+00:00"))
    except ValueError:
        raise ValueError("finance snapshot timestamp is invalid") from None
    year, month = parsed.year, parsed.month
    result = []
    for _ in range(count):
        month -= 1
        if month == 0:
            month = 12
            year -= 1
        result.append(f"{year:04d}-{month:02d}")
    return list(reversed(result))


def build_finance_decision_support(summary: dict[str, Any]) -> dict[str, Any]:
    """Build per-currency cash and burn indicators without overclaiming certainty."""
    if not isinstance(summary, dict):
        raise ValueError("finance summary must be an object")
    assurance = summary.get("assurance")
    bank = summary.get("bank_balances")
    totals = summary.get("totals")
    monthly = summary.get("monthly_totals")
    if (
        not isinstance(assurance, dict)
        or assurance.get("verified") is not False
        or not isinstance(assurance.get("checks"), dict)
        or not isinstance(bank, dict)
        or not isinstance(totals, dict)
        or not isinstance(monthly, list)
    ):
        raise ValueError("finance summary is incomplete or has an unsafe assurance state")

    checks = assurance["checks"]
    bank_freshness = checks.get("bank_balance_freshness", "UNKNOWN")
    statement_reconciliation = checks.get("full_statement_reconciliation", "NOT_ESTABLISHED")
    sync_integrity = checks.get("sync_integrity", "UNKNOWN")
    sync = summary.get("sync", {})
    latest_sync = sync.get("latest") if isinstance(sync, dict) else None

    business_totals = totals.get("business", {})
    bank_business = bank.get("balances", {}).get("business", {})
    periods = _previous_closed_months(summary.get("as_of", ""))
    monthly_index: dict[str, dict[str, dict[str, int]]] = {}
    for row in monthly:
        if not isinstance(row, dict):
            continue
        period, scope, currency = row.get("period"), row.get("scope"), row.get("currency")
        if (
            not isinstance(period, str) or re.fullmatch(r"[0-9]{4}-(0[1-9]|1[0-2])", period) is None
            or scope != "business" or not isinstance(currency, str)
            or re.fullmatch(r"[A-Z]{3}", currency) is None
        ):
            continue
        key = monthly_index.setdefault(currency, {}).setdefault(period, {
            "income_minor": 0, "expense_minor": 0, "transfer_minor": 0, "count": 0,
        })
        for field in ("income_minor", "expense_minor", "transfer_minor", "count"):
            value = row.get(field)
            if not isinstance(value, int) or isinstance(value, bool):
                raise ValueError("monthly finance aggregate contains a non-integer")
            key[field] += value

    result: dict[str, Any] = {
        "schema_version": "1.0",
        "status": "REVIEW_REQUIRED",
        "verified": False,
        "as_of": summary.get("as_of"),
        "assurance": {
            "overall_status": assurance.get("overall_status", "UNRECONCILED"),
            "bank_balance_freshness": bank_freshness,
            "sync_integrity": sync_integrity,
            "full_statement_reconciliation": statement_reconciliation,
        },
        "monthly_window_days": summary.get("monthly_window_days"),
        "business": {},
        "next_actions": [],
        "decision_boundary": "No financial action is authorized by this report. All cash/runway figures are indicators pending full statement reconciliation and human review.",
    }

    actions: list[str] = []
    if bank.get("connected_accounts", 0) == 0:
        actions.append("CONNECT_BANK_ACCOUNT")
    elif bank.get("accounts_without_balances", 0) > 0 or bank_freshness == "NO_BALANCE_DATA":
        actions.append("SYNC_BANK_BALANCES")
    elif bank_freshness in {"STALE", "PARTIAL"}:
        actions.append("REFRESH_BANK_BALANCES")
    if sync_integrity in {"WARN", "UNKNOWN", "NO_SYNC_HISTORY"}:
        actions.append("REVIEW_SYNC_HEALTH")
    if statement_reconciliation != "VERIFIED":
        actions.append("RECONCILE_FULL_STATEMENTS")
    if summary.get("total_records", 0) == 0:
        actions.append("IMPORT_FINANCIAL_HISTORY")

    currency_keys = sorted(set(business_totals) | set(bank_business))
    for currency in currency_keys:
        totals_row = business_totals.get(currency, {})
        if not isinstance(currency, str) or re.fullmatch(r"[A-Z]{3}", currency) is None or not isinstance(totals_row, dict):
            continue
        income = totals_row.get("income_minor", 0)
        expense = totals_row.get("expense_minor", 0)
        transfers = totals_row.get("transfer_minor", 0)
        count = totals_row.get("count", 0)
        if any(not isinstance(value, int) or isinstance(value, bool) for value in (income, expense, transfers, count)):
            raise ValueError("business aggregate contains a non-integer")

        balance_row = bank_business.get(currency)
        cash_balance = balance_row.get("balance_minor") if isinstance(balance_row, dict) else None
        if not isinstance(cash_balance, int) or isinstance(cash_balance, bool):
            cash_balance = None

        monthly_currency = monthly_index.get(currency, {})
        available_months = [period for period in periods if period in monthly_currency]
        coverage_complete = len(available_months) == 3
        average_burn = None
        runway = {"status": "BLOCKED_INSUFFICIENT_HISTORY", "months_x100": None}
        if coverage_complete:
            burn_total = sum(
                monthly_currency[period]["expense_minor"] - monthly_currency[period]["income_minor"]
                for period in periods
            )
            average_burn = burn_total // 3
            if average_burn <= 0:
                runway = {"status": "NO_NET_BURN_OBSERVED", "months_x100": None}
            elif cash_balance is None or bank_freshness in {"NOT_CONNECTED", "NO_BALANCE_DATA"}:
                runway = {"status": "BLOCKED_NO_BANK_BALANCE", "months_x100": None}
            elif bank_freshness != "FRESH" or (isinstance(balance_row, dict) and balance_row.get("stale_accounts", 0) > 0):
                runway = {"status": "BLOCKED_STALE_CASH", "months_x100": None}
            elif sync_integrity != "PASS":
                runway = {"status": "BLOCKED_SYNC_UNVERIFIED", "months_x100": None}
            else:
                runway = {
                    "status": "INDICATIVE_NOT_VERIFIED",
                    "months_x100": max(0, (cash_balance * 100) // average_burn),
                }

        result["business"][currency] = {
            "ledger": {
                "income_minor": income,
                "expense_minor": expense,
                "net_flow_minor": income - expense,
                "internal_transfer_net_minor": transfers,
                "record_count": count,
            },
            "cash_balance_minor": cash_balance,
            "cash_balance_freshness": bank_freshness,
            "monthly_coverage": {
                "status": "COMPLETE_FOR_THREE_CLOSED_MONTHS" if coverage_complete else "INSUFFICIENT",
                "periods": available_months,
                "required_periods": periods,
            },
            "average_monthly_net_burn_minor": average_burn,
            "runway": runway,
        }

    result["next_actions"] = list(dict.fromkeys(actions))
    if not result["business"]:
        result["status"] = "NO_BUSINESS_DATA"
    return result
