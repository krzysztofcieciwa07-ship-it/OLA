"""Tenant-bound, read-only adapter for Saldo Finance Hub.

Only the OLA tenant explicitly bound by OLA_SALDO_TENANT_ID may read the
configured Saldo workspace. The adapter exposes no write operations and
projects a deliberately narrow financial context (minor units, currency,
scope, category, dates and connector status only).
"""
from __future__ import annotations

import hmac
import ipaddress
import json
import os
import re
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit
from typing import Any

import httpx


MAX_RESPONSE_BYTES = 1_000_000
MAX_TRANSACTIONS = 250


class SaldoFinanceError(RuntimeError):
    """Base class for sanitized Saldo integration failures."""


class SaldoFinanceNotConfigured(SaldoFinanceError):
    pass


class SaldoFinanceTenantDenied(SaldoFinanceError):
    pass


class SaldoFinanceUpstreamError(SaldoFinanceError):
    pass


def _configuration_for_tenant(tenant_id: str) -> tuple[str, str, str]:
    base_url = os.getenv("OLA_SALDO_API_URL", "").strip().rstrip("/")
    api_key = os.getenv("OLA_SALDO_READONLY_API_KEY", "").strip()
    bound_tenant = os.getenv("OLA_SALDO_TENANT_ID", "").strip()
    expected_workspace = os.getenv("OLA_SALDO_WORKSPACE_ID", "").strip()
    if not base_url or len(api_key) < 32 or not bound_tenant or not expected_workspace:
        raise SaldoFinanceNotConfigured("Saldo finance integration is not configured")
    if not isinstance(tenant_id, str) or not tenant_id or not hmac.compare_digest(tenant_id, bound_tenant):
        raise SaldoFinanceTenantDenied("Saldo finance integration is not enabled for this tenant")
    _validate_base_url(base_url)
    return base_url, api_key, expected_workspace


def _validate_base_url(base_url: str) -> None:
    try:
        parsed = urlsplit(base_url)
        host = (parsed.hostname or "").rstrip(".").lower()
        port = parsed.port
    except ValueError:
        raise SaldoFinanceNotConfigured("Saldo API URL is invalid") from None

    if (
        parsed.scheme not in {"http", "https"}
        or not host
        or parsed.username
        or parsed.password
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
        or (port is not None and not 1 <= port <= 65535)
    ):
        raise SaldoFinanceNotConfigured("Saldo API URL is invalid")

    try:
        ip_address = ipaddress.ip_address(host)
        # Normalize IPv4-mapped IPv6 before checking special-purpose ranges.
        # Link-local, multicast, unspecified and reserved literal targets are
        # never valid finance API destinations, even when HTTPS and allowlisted.
        effective_ip = getattr(ip_address, "ipv4_mapped", None) or ip_address
        if (
            effective_ip.is_link_local
            or effective_ip.is_multicast
            or effective_ip.is_unspecified
            or effective_ip.is_reserved
        ):
            raise SaldoFinanceNotConfigured("Saldo API host is a prohibited special-purpose address")
        ip_address = effective_ip
        loopback = ip_address.is_loopback
        if ip_address.version == 4:
            private_network = any(
                ip_address in ipaddress.ip_network(network)
                for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
            )
        else:
            private_network = ip_address in ipaddress.ip_network("fc00::/7")
    except ValueError:
        loopback = host == "localhost"
        # A single-label DNS name is treated as an internal service name
        # (for example, Docker Compose service "saldo"), never as a public FQDN.
        private_network = "." not in host and bool(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", host)
        )

    allowlisted_hosts = {
        item.strip().lower().rstrip(".")
        for item in os.getenv("OLA_SALDO_ALLOWED_HOSTS", "").split(",")
        if item.strip()
    }
    if not loopback and host not in allowlisted_hosts:
        raise SaldoFinanceNotConfigured("Saldo API host is not allowlisted")
    # Never send the read-only bearer key over cleartext HTTP to a remote
    # FQDN or globally routable address, even when that host is allowlisted.
    if parsed.scheme == "http" and not loopback and not private_network:
        raise SaldoFinanceNotConfigured("Non-loopback Saldo API requires HTTPS")


def _remote_json(
    client: httpx.Client,
    base_url: str,
    path: str,
    *,
    params: dict[str, Any] | None = None,
    api_key: str | None = None,
) -> Any:
    headers = {"Accept": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    try:
        with client.stream("GET", f"{base_url}{path}", params=params, headers=headers) as response:
            if response.status_code != 200:
                raise SaldoFinanceUpstreamError(f"Saldo API returned HTTP {response.status_code}")
            body = bytearray()
            for chunk in response.iter_bytes():
                if len(body) + len(chunk) > MAX_RESPONSE_BYTES:
                    raise SaldoFinanceUpstreamError("Saldo API response exceeded the configured size limit")
                body.extend(chunk)
    except SaldoFinanceUpstreamError:
        raise
    except httpx.HTTPError:
        raise SaldoFinanceUpstreamError("Saldo API could not be reached") from None

    try:
        return json.loads(body)
    except (ValueError, UnicodeDecodeError, TypeError):
        raise SaldoFinanceUpstreamError("Saldo API returned invalid JSON") from None


def _integer(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _safe_timestamp(value: Any, *, optional: bool = True) -> str | None:
    if value is None and optional:
        return None
    if not isinstance(value, str) or len(value) > 80:
        raise SaldoFinanceUpstreamError("Saldo financial timestamp is invalid")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            raise ValueError("timezone required")
    except ValueError:
        raise SaldoFinanceUpstreamError("Saldo financial timestamp is invalid") from None
    return parsed.astimezone(timezone.utc).isoformat()


def _project_ledger_summary(payload: Any) -> dict[str, Any]:
    """Validate server-computed aggregates over the entire ledger, not a row page."""
    if not isinstance(payload, dict) or payload.get("schema_version") != "1.0":
        raise SaldoFinanceUpstreamError("Saldo finance summary schema is invalid")
    ledger = payload.get("ledger")
    if not isinstance(ledger, dict):
        raise SaldoFinanceUpstreamError("Saldo finance ledger aggregate is missing")
    total_records = ledger.get("total_records")
    total_rows = ledger.get("totals")
    provider_rows = ledger.get("by_provider")
    monthly_window_days = ledger.get("monthly_window_days")
    monthly_rows = ledger.get("monthly_totals")
    if (
        not _integer(total_records) or not 0 <= total_records <= 10_000_000_000
        or not isinstance(total_rows, list) or len(total_rows) > 2_000
        or not isinstance(provider_rows, list) or len(provider_rows) > 200
        or not _integer(monthly_window_days) or not 30 <= monthly_window_days <= 730
        or not isinstance(monthly_rows, list) or len(monthly_rows) > 10_000
    ):
        raise SaldoFinanceUpstreamError("Saldo finance aggregate shape is invalid")
    as_of = _safe_timestamp(payload.get("as_of"), optional=False)
    as_of_dt = datetime.fromisoformat(as_of)
    earliest_month = (as_of_dt - timedelta(days=monthly_window_days + 31)).strftime("%Y-%m")
    latest_month = as_of_dt.strftime("%Y-%m")

    totals: dict[str, dict[str, dict[str, int]]] = {}
    total_count = 0
    projected_totals = []
    for row in total_rows:
        if not isinstance(row, dict):
            raise SaldoFinanceUpstreamError("Saldo finance total row is invalid")
        scope, currency = row.get("scope"), row.get("currency")
        income, expense, transfer, count = (
            row.get("income_minor"), row.get("expense_minor"),
            row.get("transfer_minor"), row.get("count"),
        )
        if (
            not isinstance(scope, str) or scope not in {"personal", "business"}
            or not isinstance(currency, str) or re.fullmatch(r"[A-Z]{3}", currency) is None
            or not _integer(income) or not 0 <= income <= 20_000_000_000_000
            or not _integer(expense) or not 0 <= expense <= 20_000_000_000_000
            or not _integer(transfer) or abs(transfer) > 20_000_000_000_000
            or not _integer(count) or not 0 <= count <= total_records
        ):
            raise SaldoFinanceUpstreamError("Saldo finance total row failed validation")
        if currency in totals.setdefault(scope, {}):
            raise SaldoFinanceUpstreamError("Saldo finance aggregate contains duplicate scope/currency rows")
        totals[scope][currency] = {
            "income_minor": income, "expense_minor": expense,
            "transfer_minor": transfer, "count": count,
        }
        total_count += count
        projected_totals.append({
            "scope": scope, "currency": currency,
            "income_minor": income, "expense_minor": expense,
            "transfer_minor": transfer, "count": count,
            "earliest_at": _safe_timestamp(row.get("earliest_at")),
            "latest_at": _safe_timestamp(row.get("latest_at")),
        })
    if total_count != total_records:
        raise SaldoFinanceUpstreamError("Saldo finance totals do not reconcile to the complete ledger count")

    allowed_providers = {"stripe", "stripe_webhook", "sentinelops", "gocardless", "local_backup", "other"}
    projected_provider_rows = []
    provider_count = 0
    provider_aggregates: dict[tuple[str, str], dict[str, int]] = {}
    seen_provider_keys: set[tuple[str, str, str]] = set()
    for row in provider_rows:
        if not isinstance(row, dict):
            raise SaldoFinanceUpstreamError("Saldo provider aggregate row is invalid")
        provider, scope, currency = row.get("provider"), row.get("scope"), row.get("currency")
        income, expense, transfer, count = (
            row.get("income_minor"), row.get("expense_minor"),
            row.get("transfer_minor"), row.get("count"),
        )
        if (
            not isinstance(provider, str) or provider not in allowed_providers
            or not isinstance(scope, str) or scope not in {"personal", "business"}
            or not isinstance(currency, str) or re.fullmatch(r"[A-Z]{3}", currency) is None
            or not _integer(income) or not 0 <= income <= 20_000_000_000_000
            or not _integer(expense) or not 0 <= expense <= 20_000_000_000_000
            or not _integer(transfer) or abs(transfer) > 20_000_000_000_000
            or not _integer(count) or not 0 <= count <= total_records
        ):
            raise SaldoFinanceUpstreamError("Saldo provider aggregate row failed validation")
        provider_key = (provider, scope, currency)
        if provider_key in seen_provider_keys:
            raise SaldoFinanceUpstreamError("Saldo provider aggregate contains duplicate rows")
        seen_provider_keys.add(provider_key)
        provider_count += count
        aggregate_key = (scope, currency)
        aggregate = provider_aggregates.setdefault(aggregate_key, {
            "income_minor": 0, "expense_minor": 0, "transfer_minor": 0, "count": 0,
        })
        aggregate["income_minor"] += income
        aggregate["expense_minor"] += expense
        aggregate["transfer_minor"] += transfer
        aggregate["count"] += count
        projected_provider_rows.append({
            "provider": provider, "scope": scope, "currency": currency,
            "income_minor": income, "expense_minor": expense,
            "transfer_minor": transfer, "count": count,
        })
    if provider_count != total_records:
        raise SaldoFinanceUpstreamError("Saldo provider totals do not reconcile to the complete ledger count")
    for scope, currencies in totals.items():
        for currency, expected in currencies.items():
            actual = provider_aggregates.get((scope, currency))
            if actual != expected:
                raise SaldoFinanceUpstreamError("Saldo provider aggregates do not reconcile to ledger totals")
    if set(provider_aggregates) != {
        (scope, currency) for scope, currencies in totals.items() for currency in currencies
    }:
        raise SaldoFinanceUpstreamError("Saldo provider aggregation contains an unknown scope/currency")

    projected_monthly_rows = []
    monthly_count = 0
    monthly_seen: set[tuple[str, str, str]] = set()
    for row in monthly_rows:
        if not isinstance(row, dict):
            raise SaldoFinanceUpstreamError("Saldo monthly aggregate row is invalid")
        period, scope, currency = row.get("period"), row.get("scope"), row.get("currency")
        income, expense, transfer, count = (
            row.get("income_minor"), row.get("expense_minor"),
            row.get("transfer_minor"), row.get("count"),
        )
        if (
            not isinstance(period, str) or re.fullmatch(r"[0-9]{4}-(0[1-9]|1[0-2])", period) is None
            or not earliest_month <= period <= latest_month
            or not isinstance(scope, str) or scope not in {"personal", "business"}
            or not isinstance(currency, str) or re.fullmatch(r"[A-Z]{3}", currency) is None
            or not _integer(income) or not 0 <= income <= 20_000_000_000_000
            or not _integer(expense) or not 0 <= expense <= 20_000_000_000_000
            or not _integer(transfer) or abs(transfer) > 20_000_000_000_000
            or not _integer(count) or not 1 <= count <= total_records
        ):
            raise SaldoFinanceUpstreamError("Saldo monthly aggregate row failed validation")
        monthly_key = (period, scope, currency)
        if monthly_key in monthly_seen:
            raise SaldoFinanceUpstreamError("Saldo monthly aggregate contains duplicate rows")
        monthly_seen.add(monthly_key)
        monthly_count += count
        projected_monthly_rows.append({
            "period": period, "scope": scope, "currency": currency,
            "income_minor": income, "expense_minor": expense,
            "transfer_minor": transfer, "count": count,
        })
    if monthly_count > total_records:
        raise SaldoFinanceUpstreamError("Saldo monthly history exceeds the complete ledger count")

    assurance = payload.get("assurance")
    if not isinstance(assurance, dict) or assurance.get("verified") is not False:
        raise SaldoFinanceUpstreamError("Saldo assurance status is missing or unsafe")
    overall = assurance.get("overall_status")
    if overall not in {"NO_DATA", "UNRECONCILED"}:
        raise SaldoFinanceUpstreamError("Saldo cannot promote its summary to verified")
    checks = assurance.get("checks")
    expected_checks = {
        "complete_server_side_aggregation": {"PASS"},
        "scope_and_currency_separation": {"PASS"},
        "bank_balance_freshness": {"NOT_CONNECTED", "NO_BALANCE_DATA", "STALE", "PARTIAL", "FRESH"},
        "sync_integrity": {"NO_SYNC_HISTORY", "WARN", "PASS"},
        "full_statement_reconciliation": {"NOT_ESTABLISHED"},
    }
    if not isinstance(checks, dict) or set(checks) != set(expected_checks):
        raise SaldoFinanceUpstreamError("Saldo assurance checks are invalid")
    for name, states in expected_checks.items():
        if checks.get(name) not in states:
            raise SaldoFinanceUpstreamError("Saldo assurance check failed validation")

    bank_balances = _project_bank_balances(payload.get("bank_balances"))
    freshness = checks["bank_balance_freshness"]
    connected = bank_balances["connected_accounts"]
    accounts_with = bank_balances["accounts_with_balances"]
    stale_accounts = sum(
        item["stale_accounts"]
        for currencies in bank_balances["balances"].values()
        for item in currencies.values()
    )
    if freshness == "NOT_CONNECTED" and connected != 0:
        raise SaldoFinanceUpstreamError("Saldo bank freshness conflicts with connected-account count")
    if freshness == "NO_BALANCE_DATA" and (connected == 0 or accounts_with != 0):
        raise SaldoFinanceUpstreamError("Saldo bank freshness conflicts with balance coverage")
    if freshness == "FRESH" and (connected == 0 or accounts_with != connected or stale_accounts > 0):
        raise SaldoFinanceUpstreamError("Saldo marked bank balances fresh despite missing or stale accounts")
    if freshness == "PARTIAL" and (
        connected == 0 or accounts_with == 0
        or (accounts_with == connected and stale_accounts == 0)
    ):
        raise SaldoFinanceUpstreamError("Saldo partial bank state conflicts with balance coverage")
    if freshness == "STALE" and stale_accounts == 0:
        raise SaldoFinanceUpstreamError("Saldo marked bank balances stale without stale accounts")

    return {
        "total_records": total_records,
        "totals": totals,
        "by_provider": projected_provider_rows,
        "monthly_window_days": monthly_window_days,
        "monthly_totals": projected_monthly_rows,
        "bank_balances": bank_balances,
        "as_of": as_of,
        "assurance": {
            "overall_status": overall,
            "verified": False,
            "checks": {name: checks[name] for name in expected_checks},
        },
    }


def _project_bank_balances(payload: Any) -> dict[str, Any]:
    """Validate server-side bank balances without exposing account identifiers."""
    if not isinstance(payload, dict) or payload.get("provider") != "gocardless":
        raise SaldoFinanceUpstreamError("Saldo bank balance response is invalid")
    connected = payload.get("connected_accounts")
    accounts_with = payload.get("accounts_with_balances")
    accounts_without = payload.get("accounts_without_balances")
    snapshot_at = payload.get("snapshot_at")
    balances = payload.get("balances")
    if (
        not _integer(connected) or not 0 <= connected <= 10_000
        or not _integer(accounts_with) or not 0 <= accounts_with <= connected
        or not _integer(accounts_without) or accounts_without != connected - accounts_with
        or not isinstance(snapshot_at, str) or len(snapshot_at) > 80
        or not isinstance(balances, dict)
    ):
        raise SaldoFinanceUpstreamError("Saldo bank balance response failed validation")
    try:
        snapshot = datetime.fromisoformat(snapshot_at.replace("Z", "+00:00"))
        if snapshot.tzinfo is None:
            raise ValueError("timezone required")
    except ValueError:
        raise SaldoFinanceUpstreamError("Saldo bank balance timestamp is invalid") from None

    projected: dict[str, dict[str, dict[str, Any]]] = {}
    for scope, currencies in balances.items():
        if scope not in {"personal", "business"} or not isinstance(currencies, dict):
            raise SaldoFinanceUpstreamError("Saldo bank balance scope is invalid")
        scope_out: dict[str, dict[str, Any]] = {}
        for currency, row in currencies.items():
            if (
                not isinstance(currency, str)
                or re.fullmatch(r"[A-Z]{3}", currency) is None
                or not isinstance(row, dict)
            ):
                raise SaldoFinanceUpstreamError("Saldo bank balance currency is invalid")
            amount = row.get("balance_minor")
            accounts = row.get("accounts_count")
            stale = row.get("stale_accounts")
            as_of = row.get("latest_as_of")
            if (
                not _integer(amount) or abs(amount) > 20_000_000_000_000
                or not _integer(accounts) or not 0 <= accounts <= connected
                or not _integer(stale) or not 0 <= stale <= accounts
                or (as_of is not None and (not isinstance(as_of, str) or len(as_of) > 80))
            ):
                raise SaldoFinanceUpstreamError("Saldo bank balance values failed validation")
            age_hours = None
            if as_of is not None:
                try:
                    balance_time = datetime.fromisoformat(as_of.replace("Z", "+00:00"))
                    if balance_time.tzinfo is None:
                        raise ValueError("timezone required")
                    age_seconds = (datetime.now(timezone.utc) - balance_time.astimezone(timezone.utc)).total_seconds()
                    age_hours = max(0, min(876_000, int(age_seconds // 3600)))
                except ValueError:
                    raise SaldoFinanceUpstreamError("Saldo bank balance date is invalid") from None
            scope_out[currency] = {
                "balance_minor": amount,
                "accounts_count": accounts,
                "stale_accounts": stale,
                "age_hours": age_hours,
            }
        projected[scope] = scope_out
    return {
        "provider": "gocardless",
        "connected_accounts": connected,
        "accounts_with_balances": accounts_with,
        "accounts_without_balances": accounts_without,
        "snapshot_age_hours": max(
            0, min(876_000, int((datetime.now(timezone.utc) - snapshot.astimezone(timezone.utc)).total_seconds() // 3600))
        ),
        "balances": projected,
    }


def _project_sync_runs(rows: Any) -> list[dict[str, Any]]:
    if not isinstance(rows, list) or len(rows) > 200:
        raise SaldoFinanceUpstreamError("Saldo sync history is invalid")
    output = []
    for row in rows:
        if not isinstance(row, dict):
            raise SaldoFinanceUpstreamError("Saldo sync history record is invalid")
        counts = {}
        for key in ("records_received", "records_inserted", "duplicates", "rejected"):
            value = row.get(key, 0)
            if not _integer(value) or value < 0:
                raise SaldoFinanceUpstreamError("Saldo sync history record failed validation")
            counts[key] = value
        provider, status = row.get("provider"), row.get("status")
        if not isinstance(provider, str) or len(provider) > 40 or not isinstance(status, str) or len(status) > 40:
            raise SaldoFinanceUpstreamError("Saldo sync history record failed validation")
        started_at, finished_at = row.get("started_at"), row.get("finished_at")
        if (started_at is not None and (not isinstance(started_at, str) or len(started_at) > 80)) or (finished_at is not None and (not isinstance(finished_at, str) or len(finished_at) > 80)):
            raise SaldoFinanceUpstreamError("Saldo sync history record failed validation")
        output.append({
            "provider": provider,
            "status": status,
            "started_at": started_at,
            "finished_at": finished_at,
            **counts,
        })
    return output


def _project_audit_events(rows: Any) -> list[dict[str, Any]]:
    if not isinstance(rows, list) or len(rows) > 500:
        raise SaldoFinanceUpstreamError("Saldo audit history is invalid")
    output = []
    for row in rows:
        if not isinstance(row, dict):
            raise SaldoFinanceUpstreamError("Saldo audit record is invalid")
        action, resource_type, created_at = row.get("action"), row.get("resource_type"), row.get("created_at")
        if (
            not isinstance(action, str) or len(action) > 100
            or not isinstance(resource_type, str) or len(resource_type) > 80
            or not isinstance(created_at, str) or len(created_at) > 80
        ):
            raise SaldoFinanceUpstreamError("Saldo audit record failed validation")
        # Omit detail, record identifiers and payload fragments: audit records
        # can contain operational text not needed by a planning agent.
        output.append({"action": action, "resource_type": resource_type, "created_at": created_at})
    return output


def get_saldo_finance_context(tenant_id: str) -> dict[str, Any]:
    """Fetch complete server-side aggregates; no transaction-detail pagination."""
    base_url, api_key, expected_workspace = _configuration_for_tenant(tenant_id)
    try:
        with httpx.Client(
            timeout=httpx.Timeout(8.0, connect=2.5),
            follow_redirects=False,
            trust_env=False,
        ) as client:
            status = _remote_json(client, base_url, "/api/v1/status")
            raw_finance = _remote_json(client, base_url, "/api/v1/finance-summary", api_key=api_key)
            raw_runs = _remote_json(
                client, base_url, "/api/v1/sync-runs",
                params={"limit": 20}, api_key=api_key,
            )
            raw_audit = _remote_json(
                client, base_url, "/api/v1/audit-events",
                params={"limit": 50}, api_key=api_key,
            )
    except SaldoFinanceError:
        raise
    except httpx.HTTPError:
        raise SaldoFinanceUpstreamError("Saldo API could not be reached") from None

    if not isinstance(status, dict):
        raise SaldoFinanceUpstreamError("Saldo status response is invalid")
    version, database, workspace_id = status.get("version"), status.get("database"), status.get("workspace_id")
    integrations = status.get("integrations")
    if (
        not isinstance(version, str) or len(version) > 40
        or not isinstance(database, str) or len(database) > 40
        or not isinstance(workspace_id, str) or len(workspace_id) > 80
        or not isinstance(integrations, dict)
    ):
        raise SaldoFinanceUpstreamError("Saldo status response failed validation")
    if not hmac.compare_digest(workspace_id, expected_workspace):
        raise SaldoFinanceUpstreamError("Saldo workspace does not match the configured tenant binding")

    if (
        not isinstance(raw_finance, dict)
        or not isinstance(raw_finance.get("workspace_id"), str)
        or not hmac.compare_digest(raw_finance["workspace_id"], expected_workspace)
    ):
        raise SaldoFinanceUpstreamError("Saldo finance summary workspace binding does not match")
    finance = _project_ledger_summary(raw_finance)
    sync_runs = _project_sync_runs(raw_runs)
    sync_integrity = finance["assurance"]["checks"]["sync_integrity"]
    sync_problem = any(
        row["status"] != "succeeded" or row["rejected"] > 0
        for row in sync_runs
    )
    if sync_integrity == "NO_SYNC_HISTORY" and sync_runs:
        raise SaldoFinanceUpstreamError("Saldo sync assurance conflicts with sync history")
    if sync_integrity == "PASS" and (not sync_runs or sync_problem):
        raise SaldoFinanceUpstreamError("Saldo marked sync integrity clean despite missing or failed runs")
    if sync_integrity == "WARN" and (not sync_runs or not sync_problem):
        raise SaldoFinanceUpstreamError("Saldo sync warning conflicts with sync history")
    audit_events = _project_audit_events(raw_audit)
    return {
        "schema_version": "1.0",
        "source": {
            "system": "saldo_finance_hub",
            "version": version,
            "workspace_id": workspace_id,
            "database": database,
            "integrations": {
                str(key): str(value)[:40]
                for key, value in integrations.items()
                if isinstance(key, str) and isinstance(value, str)
            },
        },
        "fetched_at": datetime.now(timezone.utc).isoformat(),
        "as_of": finance["as_of"],
        "total_records": finance["total_records"],
        "currency_policy": "All amounts are integer minor units; totals are separated by scope and currency.",
        "totals": finance["totals"],
        "by_provider": finance["by_provider"],
        "monthly_window_days": finance["monthly_window_days"],
        "monthly_totals": finance["monthly_totals"],
        "bank_balances": finance["bank_balances"],
        "assurance": finance["assurance"],
        "sync_runs": sync_runs,
        "audit_events": audit_events,
    }


def get_saldo_finance_summary(tenant_id: str) -> dict[str, Any]:
    """Return a compact, description-free snapshot for an explicitly invoked NINA tool.

    The full read-only adapter is useful for API clients. NINA receives only
    per-currency aggregates and sync health; transaction descriptions,
    identifiers, individual records and audit text are deliberately omitted.
    """
    context = get_saldo_finance_context(tenant_id)
    sync_runs = context["sync_runs"]
    latest_run = None
    if sync_runs:
        latest = sync_runs[0]
        latest_run = {
            "provider": latest["provider"],
            "status": latest["status"],
            "started_at": latest["started_at"],
            "finished_at": latest["finished_at"],
            "records_received": latest["records_received"],
            "records_inserted": latest["records_inserted"],
            "duplicates": latest["duplicates"],
            "rejected": latest["rejected"],
        }
    # Only emit fixed protocol labels into the LLM workflow. These fields
    # originate in a remote service/database and must not become free-form
    # prompt content even though the workspace itself is explicitly pinned.
    raw_source = context["source"]
    allowed_integrations = {
        "stripe_pull", "stripe_webhook", "sentinelops_ingest",
        "open_banking", "accounting", "crm",
    }
    allowed_integration_states = {
        "connected", "configured", "error", "not_configured",
        "needs_restricted_key", "needs_signing_secret", "needs_hmac_secret",
        "partial", "authorization_required",
    }
    integrations = {
        key: value
        for key, value in raw_source["integrations"].items()
        if key in allowed_integrations and value in allowed_integration_states
    }
    safe_version = raw_source["version"] if re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", raw_source["version"]) else "unknown"
    safe_database = raw_source["database"] if raw_source["database"] in {"connected", "error"} else "unknown"
    safe_latest = None
    if latest_run is not None:
        safe_latest = {
            "provider": latest_run["provider"] if latest_run["provider"] in {"stripe", "stripe_webhook", "local_backup", "sentinelops", "gocardless"} else "unknown",
            "status": latest_run["status"] if latest_run["status"] in {"succeeded", "partial", "failed", "running"} else "unknown",
            "records_received": latest_run["records_received"],
            "records_inserted": latest_run["records_inserted"],
            "duplicates": latest_run["duplicates"],
            "rejected": latest_run["rejected"],
        }
    result = {
        "schema_version": "1.0",
        "source": {
            "system": "saldo_finance_hub",
            "version": safe_version,
            "database": safe_database,
            "integrations": integrations,
        },
        "fetched_at": context["fetched_at"],
        "as_of": context["as_of"],
        "currency_policy": "All totals use integer minor units and stay separated by currency and scope.",
        "totals": context["totals"],
        "by_provider": context["by_provider"],
        "monthly_window_days": context["monthly_window_days"],
        "monthly_totals": context["monthly_totals"],
        "transaction_count": context["total_records"],
        "bank_balances": context["bank_balances"],
        "assurance": context["assurance"],
        "sync": {
            "runs_count": len(sync_runs),
            "latest": safe_latest,
        },
        "audit": {
            "events_count": len(context["audit_events"]),
        },
    }
    from .saldo_decisions import build_finance_decision_support
    result["decision_support"] = build_finance_decision_support(result)
    return result
