"""Authenticated advisory integration from OLA to the Vantage Model A API.

Vantage is a risk-signal producer only. Its response is bound to the exact task
digest and an operator-pinned source commit, then stored in OLA's existing V4
Evidence chain. It never authorizes execution or replaces OLA Human Gate.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import ssl
import uuid
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request, build_opener

from sqlalchemy import select

from .database import begin_write_transaction
from .afe_event_ingest import AFEEventValidationError, validate_afe_event
from .evidence_writer import append_evidence_v4_locked
from .igor_evidence_verifier import trusted_record, verify_chain
from .models import EvidenceRecord


_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
_ALLOWED_TASK_TYPES = frozenset({"research", "risk", "compliance", "security", "data"})
_ALLOWED_DECISIONS = frozenset({"ALLOW", "HUMAN_APPROVAL", "BLOCK"})


class VantageAdapterError(RuntimeError):
    """Vantage is unavailable, misconfigured, or returned an untrusted response."""


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def vantage_advisory_enabled(environ=None) -> bool:
    env = os.environ if environ is None else environ
    return env.get("OLA_VANTAGE_ADVISORY_ENABLED", "").casefold() in {"1", "true", "yes"}


def _configuration(environ=None) -> dict:
    env = os.environ if environ is None else environ
    endpoint = env.get("OLA_VANTAGE_EVALUATION_URL", "").strip()
    token = env.get("OLA_VANTAGE_API_TOKEN", "").strip()
    expected_commit = env.get("OLA_VANTAGE_EXPECTED_COMMIT", "").strip().lower()
    allowed_tenant_id = env.get("OLA_VANTAGE_ALLOWED_TENANT_ID", "").strip()
    raw_hosts = env.get("OLA_VANTAGE_ALLOWED_HOSTS", "")
    allowed_hosts = {
        item.strip().lower().rstrip(".")
        for item in raw_hosts.split(",")
        if item.strip()
    }
    if not endpoint or not token or not expected_commit or not allowed_hosts:
        raise VantageAdapterError("Vantage advisory configuration is incomplete")
    if env.get("OLA_VANTAGE_DATA_TRANSFER_APPROVED", "").casefold() not in {"1", "true", "yes"}:
        raise VantageAdapterError("Vantage task-data transfer has not been explicitly approved")
    try:
        parsed = urlsplit(endpoint)
        port = parsed.port
    except ValueError:
        raise VantageAdapterError("Vantage evaluation URL is invalid") from None
    host = (parsed.hostname or "").lower().rstrip(".")
    if (
        parsed.scheme != "https"
        or not host
        or host not in allowed_hosts
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path != "/v1/evaluate"
        or parsed.query
        or parsed.fragment
        or port not in (None, 443)
    ):
        raise VantageAdapterError(
            "Vantage destination must be an allowlisted HTTPS /v1/evaluate endpoint"
        )
    if (
        not 32 <= len(token) <= 512
        or any(ord(char) < 33 or ord(char) > 126 for char in token)
    ):
        raise VantageAdapterError("Vantage API credential is invalid")
    if _COMMIT_RE.fullmatch(expected_commit) is None:
        raise VantageAdapterError("Vantage expected source commit must be a full Git SHA")
    try:
        if str(uuid.UUID(allowed_tenant_id)) != allowed_tenant_id:
            raise ValueError
    except (ValueError, TypeError, AttributeError):
        raise VantageAdapterError("Vantage advisory must be pinned to one canonical staging tenant UUID") from None
    raw_timeout = env.get("OLA_VANTAGE_TIMEOUT_SECONDS", "5").strip()
    try:
        timeout = float(raw_timeout)
    except ValueError:
        raise VantageAdapterError("Vantage timeout configuration is invalid") from None
    if not 0.1 <= timeout <= 15:
        raise VantageAdapterError("Vantage timeout must be between 0.1 and 15 seconds")
    return {
        "endpoint": endpoint,
        "token": token,
        "expected_commit": expected_commit,
        "allowed_tenant_id": allowed_tenant_id,
        "timeout": timeout,
    }


def expected_vantage_commit(environ=None) -> str:
    """Return the non-secret source pin used by workers for Evidence revalidation."""
    env = os.environ if environ is None else environ
    value = env.get("OLA_VANTAGE_EXPECTED_COMMIT", "").strip().lower()
    if _COMMIT_RE.fullmatch(value) is None:
        raise VantageAdapterError("Vantage expected source commit must be a full Git SHA")
    return value

def expected_vantage_tenant_id(environ=None) -> str:
    """Return the single tenant permitted to send work to this shared Vantage runtime."""
    env = os.environ if environ is None else environ
    value = env.get("OLA_VANTAGE_ALLOWED_TENANT_ID", "").strip()
    try:
        if str(uuid.UUID(value)) != value:
            raise ValueError
    except (ValueError, TypeError, AttributeError):
        raise VantageAdapterError("Vantage advisory tenant allowlist is unavailable or invalid") from None
    return value


def _validate_response(value: object, *, task_digest: str, task_type: str, expected_commit: str) -> dict:
    if not isinstance(value, dict):
        raise VantageAdapterError("Vantage returned a non-object response")
    try:
        request_id = str(uuid.UUID(value.get("request_id", "")))
    except (ValueError, TypeError, AttributeError):
        raise VantageAdapterError("Vantage response request ID is invalid") from None
    if (
        value.get("schema") != "vantage-evaluation-response/v1"
        or request_id != value.get("request_id")
        or value.get("runtime_commit") != expected_commit
        or value.get("task_sha256") != task_digest
        or value.get("task_type") != task_type
        or value.get("source_class") != "anonymous_tool"
        or value.get("source_classification") != "server_assigned_conservative_default"
        or value.get("decision") not in _ALLOWED_DECISIONS
        or value.get("effect_authorization") != "NONE"
    ):
        raise VantageAdapterError("Vantage response is not bound to the requested task and trusted runtime")
    for field in ("detector_score", "synthetic_stability_score", "incident_score"):
        score = value.get(field)
        if not isinstance(score, int) or isinstance(score, bool) or not 0 <= score <= 100:
            raise VantageAdapterError(f"Vantage response field {field} is invalid")
    agent = value.get("agent")
    if not isinstance(agent, str) or not agent or len(agent) > 128:
        raise VantageAdapterError("Vantage response agent label is invalid")
    return {
        "request_id": request_id,
        "runtime_commit": expected_commit,
        "task_sha256": task_digest,
        "task_type": task_type,
        "source_class": "anonymous_tool",
        "decision": value["decision"],
        "detector_score": value["detector_score"],
        "synthetic_stability_score": value["synthetic_stability_score"],
        "incident_score": value["incident_score"],
        "agent": agent,
        "effect_authorization": "NONE",
    }


def _request_vantage(task_text: str, task_type: str, config: dict, *, opener=None) -> dict:
    encoded = json.dumps(
        {"task_text": task_text, "task_type": task_type},
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    request = Request(
        config["endpoint"],
        data=encoded,
        headers={
            "Authorization": "Bearer " + config["token"],
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        method="POST",
    )
    client = opener or build_opener(
        ProxyHandler({}),
        HTTPSHandler(context=ssl.create_default_context()),
        _NoRedirectHandler(),
    )
    try:
        with client.open(request, timeout=config["timeout"]) as response:
            if response.status != 200:
                raise VantageAdapterError("Vantage evaluation endpoint rejected the request")
            raw = response.read(32 * 1024 + 1)
    except HTTPError as exc:
        raise VantageAdapterError(f"Vantage evaluation returned HTTP {exc.code}") from None
    except (URLError, TimeoutError, OSError):
        raise VantageAdapterError("Vantage evaluation endpoint could not be reached") from None
    if len(raw) > 32 * 1024:
        raise VantageAdapterError("Vantage response exceeds the 32 KiB limit")
    try:
        response_json = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise VantageAdapterError("Vantage returned malformed JSON") from None
    digest = hashlib.sha256(task_text.encode("utf-8")).hexdigest()
    return _validate_response(
        response_json,
        task_digest=digest,
        task_type=task_type,
        expected_commit=config["expected_commit"],
    )


def _tenant_chain(db, tenant_id: str) -> tuple[list[dict], list]:
    rows = db.scalars(
        select(EvidenceRecord)
        .where(EvidenceRecord.tenant_id == tenant_id)
        .order_by(EvidenceRecord.seq.asc())
    ).all()
    records = [{
        "id": row.id,
        "tenant_id": row.tenant_id,
        "seq": row.seq,
        "record_type": row.record_type,
        "prev_hash": row.prev_hash,
        "record_hash": row.record_hash,
        "payload_json": row.payload_json,
    } for row in rows]
    valid, reason = verify_chain(records)
    if not valid:
        raise VantageAdapterError(f"OLA tenant Evidence chain is invalid: {reason}")
    return records, rows


def _assessment_from_record(
    record: dict,
    *,
    tenant_id: str,
    order_id: str,
    request_hash: str,
    expected_commit: str,
) -> dict:
    try:
        payload = json.loads(record["payload_json"])
    except (TypeError, ValueError):
        raise VantageAdapterError("stored Vantage assessment Evidence is invalid JSON") from None
    assessment = payload.get("assessment") if isinstance(payload, dict) else None
    event = payload.get("event") if isinstance(payload, dict) else None
    trust = payload.get("trust") if isinstance(payload, dict) else None
    if (
        not isinstance(payload, dict)
        or payload.get("schema_version") != "ola.afe.vantage.receipt.v1"
        or payload.get("tenant_id") != tenant_id
        or payload.get("order_id") != order_id
        or payload.get("request_hash") != request_hash
        or payload.get("task_sha256") != request_hash
        or not isinstance(event, dict)
        or event.get("schema_version") != "afe.event.v1"
        or event.get("event_type") != "decision.issued"
        or event.get("tenant_id") != tenant_id
        or event.get("subject", {}).get("task_digest_sha256") != request_hash
        or event.get("producer", {}).get("source_commit") != expected_commit
        or event.get("decision", {}).get("outcome") != (assessment or {}).get("decision")
        or not isinstance(assessment, dict)
        or assessment.get("task_sha256") != request_hash
        or assessment.get("runtime_commit") != expected_commit
        or assessment.get("decision") not in _ALLOWED_DECISIONS
        or assessment.get("effect_authorization") != "NONE"
        or not isinstance(trust, dict)
        or trust.get("vantage_transport_authenticated") is not True
        or trust.get("afe_event_schema_validated") is not True
        or trust.get("vantage_reported_commit_matches_expected") is not True
        or trust.get("vantage_response_signature_verified") is not False
        or trust.get("vantage_runtime_attestation_verified") is not False
        or trust.get("decision_semantically_verified") is not False
        or trust.get("sandbox_isolation_verified") is not False
        or trust.get("effect_authorization") != "NONE"
    ):
        raise VantageAdapterError(
            "stored Vantage assessment is stale, mismatched, or has invalid trust labels"
        )
    return {
        **assessment,
        "status": "REUSED",
        "record_id": record["id"],
        "record_type": record["record_type"],
        "seq": record["seq"],
        "record_hash": record["record_hash"],
    }


def ensure_vantage_order_assessment(
    db,
    *,
    tenant_id: str,
    order_id: str,
    request_hash: str,
    task_text: str,
    task_type: str = "risk",
) -> dict | None:
    """Assess one paid order with Vantage once and append the result to OLA Evidence.

    The tenant Evidence lock is held across the bounded remote call. This keeps
    concurrent challenge requests from producing competing assessments for the
    same order. Only the task digest and the Vantage result are stored; task text
    remains in the private CheckoutOrder row. Vantage never receives an OLA
    execution credential and its verdict never grants an execution permit.
    """
    if not vantage_advisory_enabled():
        return None
    if not isinstance(task_text, str) or not task_text.strip():
        raise VantageAdapterError("Vantage assessment task is empty")
    if len(task_text.encode("utf-8")) > 32 * 1024:
        raise VantageAdapterError("Vantage assessment task exceeds its input limit")
    if task_type not in _ALLOWED_TASK_TYPES:
        raise VantageAdapterError("Vantage assessment task type is unsupported")
    computed_hash = hashlib.sha256(task_text.encode("utf-8")).hexdigest()
    if not isinstance(request_hash, str) or not hmac.compare_digest(computed_hash, request_hash):
        raise VantageAdapterError("paid order task does not match the stored request digest")
    try:
        str_order_id = str(uuid.UUID(order_id))
        str_tenant_id = str(uuid.UUID(tenant_id))
    except (ValueError, TypeError, AttributeError):
        raise VantageAdapterError("Vantage assessment resource identity is invalid") from None
    if str_order_id != order_id or str_tenant_id != tenant_id:
        raise VantageAdapterError("Vantage assessment identifiers must be canonical UUIDs")

    config = _configuration()
    if config["allowed_tenant_id"] != tenant_id:
        raise VantageAdapterError("tenant is not allowlisted for the shared Vantage advisory runtime")
    if db.get_bind().dialect.name == "sqlite" and db.in_transaction():
        # Signed Human Gate is PostgreSQL-only. This branch supports safe local
        # integration tests without nesting SQLite's BEGIN IMMEDIATE.
        db.rollback()
    try:
        begin_write_transaction(db, tenant_id=tenant_id)
        records, _rows = _tenant_chain(db, tenant_id)
        prior = []
        for record in records:
            if record["record_type"] != "afe.vantage_decision":
                continue
            try:
                payload = json.loads(record["payload_json"])
            except (TypeError, ValueError):
                raise VantageAdapterError("existing Vantage Evidence payload is invalid") from None
            if not isinstance(payload, dict) or payload.get("order_id") != order_id:
                continue
            if payload.get("request_hash") != request_hash:
                raise VantageAdapterError(
                    "a Vantage assessment already exists for this order with a different task digest"
                )
            if not trusted_record(record):
                raise VantageAdapterError("existing Vantage assessment is not a trusted OLA record")
            prior.append(record)
        if len(prior) > 1:
            raise VantageAdapterError("multiple Vantage assessments exist for this paid order")
        if prior:
            reused = _assessment_from_record(
                prior[0],
                tenant_id=tenant_id,
                order_id=order_id,
                request_hash=request_hash,
                expected_commit=config["expected_commit"],
            )
            db.rollback()
            return reused

        remote = _request_vantage(task_text, task_type, config)
        received_at = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
        afe_event = {
            "schema_version": "afe.event.v1",
            "event_id": str(uuid.uuid4()),
            "event_type": "decision.issued",
            "occurred_at": received_at,
            "producer": {
                "system": "Vantage",
                "component": "VantageGate",
                "version": "0.1.0",
                "source_commit": remote["runtime_commit"],
            },
            "tenant_id": tenant_id,
            "request_id": remote["request_id"],
            "trace_id": uuid.uuid4().hex,
            "correlation_id": order_id,
            "actor": {
                "actor_type": "service",
                "actor_ref": "vantage-api",
            },
            "subject": {
                "source_id": remote["source_class"],
                "task_digest_sha256": computed_hash,
            },
            "decision": {
                "gate": "vantage-prototype-policy",
                "outcome": remote["decision"],
                "reason_codes": ["VANTAGE_RULE_BASED_HEURISTIC"],
                "decided_at": received_at,
            },
            "verification": {
                "status": "NOT_ASSESSED",
                "verifier": "none",
            },
            "execution": {
                "state": "NOT_AUTHORIZED",
            },
            "sandbox": {
                "assertion": "SIMULATION_ONLY",
            },
            "payload": {
                "task_type": remote["task_type"],
                "agent": remote["agent"],
                "detector_score": remote["detector_score"],
                "synthetic_stability_score": remote["synthetic_stability_score"],
                "incident_score": remote["incident_score"],
                "source_class": remote["source_class"],
                "source_classification": "server_assigned_conservative_default",
                "effect_authorization": "NONE",
            },
        }
        try:
            afe_event = validate_afe_event(afe_event, authenticated_tenant_id=tenant_id)
        except (AFEEventValidationError, RuntimeError):
            raise VantageAdapterError("Vantage response could not be represented as a valid AFE v1 event") from None

        payload = {
            "schema_version": "ola.afe.vantage.receipt.v1",
            "tenant_id": tenant_id,
            "order_id": order_id,
            "request_hash": request_hash,
            "task_sha256": computed_hash,
            "received_at": received_at,
            "event": afe_event,
            "assessment": remote,
            "trust": {
                "vantage_transport_authenticated": True,
                "afe_event_schema_validated": True,
                "vantage_reported_commit_matches_expected": True,
                "vantage_response_signature_verified": False,
                "vantage_runtime_attestation_verified": False,
                "decision_semantically_verified": False,
                "original_task_source_verified": False,
                "sandbox_isolation_verified": False,
                "effect_authorization": "NONE",
            },
        }
        appended = append_evidence_v4_locked(
            db,
            tenant_id,
            "afe.vantage_decision",
            payload,
            producer_id="ola_runtime",
        )
        db.commit()
        return {
            **remote,
            "status": "ASSESSED",
            "record_id": appended["id"],
            "record_type": "afe.vantage_decision",
            "seq": appended["seq"],
            "record_hash": appended["record_hash"],
            "decision_semantically_verified": False,
            "sandbox_isolation_verified": False,
            "vantage_response_signature_verified": False,
            "vantage_runtime_attestation_verified": False,
            "effect_authorization": "NONE",
        }
    except Exception:
        db.rollback()
        raise
