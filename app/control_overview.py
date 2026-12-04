"""Read-only, fail-closed overview projection for the OLA owner panel.

This module intentionally reports missing external adapters as UNKNOWN or
NOT_CONNECTED. It never infers worker, tenant-isolation, billing or release
status from API liveness or from code that merely supports those capabilities.
"""
from datetime import datetime, timedelta, timezone
import re
from typing import Any, Literal

from pydantic import BaseModel, Field


ObservationStatus = Literal[
    "VERIFIED",
    "ONLINE",
    "DEGRADED",
    "ERROR",
    "STALE",
    "UNKNOWN",
    "NOT_CONNECTED",
    "BLOCKED",
]
Freshness = Literal["FRESH", "STALE", "UNKNOWN"]
_SOURCE_COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
_SNAPSHOT_TTL = timedelta(seconds=15)


class ControlObservation(BaseModel):
    source_id: str
    source_type: str
    resource_id: str
    observed_at: datetime
    source_version: str | None
    status: ObservationStatus
    freshness: Freshness
    evidence_ref: str | None
    last_error: str | None
    expires_at: datetime
    details: dict[str, Any] = Field(default_factory=dict)


class ControlOverview(BaseModel):
    schema_version: Literal["ola.control-overview/v1"] = "ola.control-overview/v1"
    generated_at: datetime
    overall_status: Literal["BLOCKED", "DEGRADED", "UNKNOWN", "VERIFIED"]
    production_acceptance: Literal["BLOCKED", "NOT_VERIFIED", "VERIFIED"]
    partial: bool
    source_observations: list[ControlObservation]
    errors: list[str] = Field(default_factory=list)


def _observation(
    *,
    source_id: str,
    source_type: str,
    resource_id: str,
    observed_at: datetime,
    expires_at: datetime,
    source_version: str | None,
    status: ObservationStatus,
    freshness: Freshness,
    evidence_ref: str | None = None,
    last_error: str | None = None,
    details: dict[str, Any] | None = None,
) -> ControlObservation:
    return ControlObservation(
        source_id=source_id,
        source_type=source_type,
        resource_id=resource_id,
        observed_at=observed_at,
        source_version=source_version,
        status=status,
        freshness=freshness,
        evidence_ref=evidence_ref,
        last_error=last_error,
        expires_at=expires_at,
        details=details or {},
    )


def build_control_overview(
    *,
    readiness: dict[str, Any],
    readiness_http_status: int,
    source_commit: str | None,
) -> ControlOverview:
    """Normalize only facts actually observed by this API request.

    \`\`source_commit\`\` must come from immutable build metadata. Callers must
    pass None when strict build metadata is not enabled or not verifiable.
    """
    now = datetime.now(timezone.utc)
    expires_at = now + _SNAPSHOT_TTL
    commit = source_commit if isinstance(source_commit, str) and _SOURCE_COMMIT_RE.fullmatch(source_commit) else None

    core_ready = readiness_http_status == 200 and readiness.get("core_status") == "READY"
    core_status: ObservationStatus = "ONLINE" if core_ready else "BLOCKED"
    failed_checks = readiness.get("failed_checks")
    if not isinstance(failed_checks, list):
        failed_checks = []

    observations = [
        _observation(
            source_id="ola.api.liveness",
            source_type="http_liveness",
            resource_id="ola-api",
            observed_at=now,
            expires_at=expires_at,
            source_version=commit,
            status="ONLINE",
            freshness="FRESH",
            evidence_ref="GET /control/v1/overview (request completed)",
            details={"scope": "api_process_liveness_only"},
        ),
        _observation(
            source_id="ola.api.core_readiness",
            source_type="core_readiness",
            resource_id="ola-api/core",
            observed_at=now,
            expires_at=expires_at,
            source_version=commit,
            status=core_status,
            freshness="FRESH",
            evidence_ref="GET /readyz (evaluated within this request)",
            last_error=(None if core_ready else "CORE readiness returned BLOCKED; inspect failed_checks."),
            details={
                "core_status": readiness.get("core_status", "UNKNOWN"),
                "scope": readiness.get("scope", "local_core_only"),
                "failed_checks": [str(item) for item in failed_checks[:32]],
                "system_acceptance": readiness.get("system_acceptance", "NOT_VERIFIED"),
            },
        ),
        _observation(
            source_id="ola.build.source_commit",
            source_type="immutable_build_provenance",
            resource_id="ola-api/build",
            observed_at=now,
            expires_at=expires_at,
            source_version=commit,
            status="VERIFIED" if commit else "UNKNOWN",
            freshness="FRESH" if commit else "UNKNOWN",
            evidence_ref="ola-build-info.json" if commit else None,
            last_error=(None if commit else "Strict immutable build metadata is not available or not verifiable."),
            details={"sha_format": "full_git_commit_sha"},
        ),
        _observation(
            source_id="ola.worker.paid_order",
            source_type="worker_heartbeat",
            resource_id="ola-paid-order-worker",
            observed_at=now,
            expires_at=expires_at,
            source_version=None,
            status="NOT_CONNECTED",
            freshness="UNKNOWN",
            last_error="The API has no authenticated live worker-heartbeat adapter; worker state is not inferred.",
        ),
        _observation(
            source_id="github.release_gate",
            source_type="github_actions_status",
            resource_id="canonical-main-release-gates",
            observed_at=now,
            expires_at=expires_at,
            source_version=None,
            status="NOT_CONNECTED",
            freshness="UNKNOWN",
            last_error="No server-side GitHub read adapter is configured in this API process.",
        ),
        _observation(
            source_id="database.tenant_isolation",
            source_type="tenant_rls_acl_audit",
            resource_id="tenant-tables-and-runtime-roles",
            observed_at=now,
            expires_at=expires_at,
            source_version=None,
            status="UNKNOWN",
            freshness="UNKNOWN",
            last_error="CORE readiness is not a complete tenant RLS/ACL audit; no separate live tenant-isolation observation is exposed.",
        ),
        _observation(
            source_id="billing.real_payment_status",
            source_type="payment_provider_reconciliation",
            resource_id="real-payments-and-settlement",
            observed_at=now,
            expires_at=expires_at,
            source_version=None,
            status="UNKNOWN",
            freshness="UNKNOWN",
            last_error="This API does not independently verify provider LIVE mode, paid invoices or settlement reconciliation.",
        ),
        _observation(
            source_id="ola.governance.owner_rbac",
            source_type="owner_operator_authentication",
            resource_id="control-plane-owner-session",
            observed_at=now,
            expires_at=expires_at,
            source_version=None,
            status="NOT_CONNECTED",
            freshness="UNKNOWN",
            last_error="A dedicated shared control-plane key gates this endpoint; per-operator RBAC and SSO/MFA are not connected.",
            details={"auth_mode": "shared_control_plane_secret", "per_operator_rbac": False, "sso_mfa": False},
        ),
        _observation(
            source_id="ola.governance.human_gate",
            source_type="operator_identity_and_approval",
            resource_id="production-human-gate",
            observed_at=now,
            expires_at=expires_at,
            source_version=commit,
            status="UNKNOWN",
            freshness="UNKNOWN",
            last_error="No independently verified owner SSO/MFA approval record is available from this API.",
        ),
        _observation(
            source_id="ola.system.production_acceptance",
            source_type="release_acceptance",
            resource_id="ola-production",
            observed_at=now,
            expires_at=expires_at,
            source_version=commit,
            status="BLOCKED",
            freshness="FRESH",
            evidence_ref="GET /readyz plus required source observations",
            last_error="Production acceptance is blocked: CORE readiness is not system acceptance, and required worker, tenant-isolation, release, commercial, owner RBAC and Human Gate evidence is incomplete or unavailable.",
            details={
                "system_acceptance": "NOT_VERIFIED",
                "required_gate_policy": "all_required_observations_verified_and_human_gate_approved",
            },
        ),
    ]

    errors = [
        item.last_error
        for item in observations
        if item.last_error is not None
    ]
    observed_statuses = {item.source_id: item.status for item in observations}
    accepted_statuses = {
        "ola.api.liveness": {"ONLINE", "VERIFIED"},
        "ola.api.core_readiness": {"ONLINE", "VERIFIED"},
        "ola.build.source_commit": {"VERIFIED"},
        "ola.worker.paid_order": {"VERIFIED"},
        "github.release_gate": {"VERIFIED"},
        "database.tenant_isolation": {"VERIFIED"},
        "billing.real_payment_status": {"VERIFIED"},
        "ola.governance.owner_rbac": {"VERIFIED"},
        "ola.governance.human_gate": {"VERIFIED"},
    }
    required_sources_verified = all(
        observed_statuses.get(source_id) in allowed
        for source_id, allowed in accepted_statuses.items()
    )
    system_acceptance_verified = readiness.get("system_acceptance") == "VERIFIED"
    accepted = required_sources_verified and system_acceptance_verified
    production_status = "VERIFIED" if accepted else "BLOCKED"
    partial = not accepted or any(
        item.status not in {"VERIFIED", "ONLINE"} for item in observations
    )

    # Fail closed: the system-level result cannot become VERIFIED merely
    # because the local API and core readiness checks happen to pass.
    return ControlOverview(
        generated_at=now,
        overall_status=production_status,
        production_acceptance=production_status,
        partial=partial,
        source_observations=observations,
        errors=errors,
    )
