"""Fail-closed AFE v1 evidence ingress into OLA's existing V4 chain.

The API-key-authenticated tenant is authoritative. Envelope producer, decision,
verification and sandbox fields remain producer claims unless another verifier
attests to them. This module never executes or authorizes side effects.
"""
from __future__ import annotations

from datetime import datetime, timezone
import asyncio
import copy
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import re
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError

from .api_key_hashing import api_key_fingerprint
from .database import SessionLocal, begin_write_transaction
from .evidence_v4 import V4_META_KEY
from .evidence_writer import append_evidence_v4_locked
from .hashchain import canonical_json
from .models import ApiKey, EvidenceRecord


_SCHEMA_PATH = Path(__file__).resolve().parents[1] / "contracts" / "afe-api-v1" / "afe-event-envelope-v1.schema.json"
_MAX_EVENT_BYTES = 256 * 1024
_MAX_EVENT_NODES = 4096
_MAX_EVENT_DEPTH = 16
_HEX_64 = re.compile(r"^[0-9a-f]{64}$")
_ALLOWED_EVENT_TYPES = frozenset({
    "task.received",
    "task.routed",
    "gate.assessed",
    "decision.issued",
    "approval.requested",
    "approval.verified",
    "evidence.appended",
    "evidence.verified",
    "sandbox.observed",
    "incident.opened",
    "incident.closed",
})
_ALLOWED_EXECUTION_STATES = frozenset({
    "NOT_REQUESTED",
    "PENDING",
    "NOT_AUTHORIZED",
    "UNKNOWN",
})
_FORBIDDEN_SECRET_KEYS = frozenset({
    "apikey", "accesstoken", "refreshtoken", "authorization", "bearertoken",
    "clientsecret", "credential", "credentials", "password", "privatekey",
    "secret", "secretkey", "signingkey", "token",
})


class AFEEventValidationError(ValueError):
    def __init__(self, message: str, *, status_code: int = 422, code: str = "AFE_EVENT_INVALID"):
        super().__init__(message)
        self.status_code = status_code
        self.code = code


class AFEEventConflict(ValueError):
    """Same tenant reused an event ID or idempotency key for different content."""


def load_afe_event_schema() -> dict[str, Any]:
    try:
        schema = json.loads(_SCHEMA_PATH.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(schema)
    except (OSError, ValueError) as exc:
        raise RuntimeError("AFE event schema is unavailable or invalid") from exc
    return schema


def validate_afe_event(event: Any, *, authenticated_tenant_id: str) -> dict[str, Any]:
    if not isinstance(event, dict):
        raise AFEEventValidationError("event must be a JSON object", status_code=400)
    try:
        encoded = canonical_json(event).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise AFEEventValidationError("event cannot be canonicalized", status_code=400) from exc
    if len(encoded) > _MAX_EVENT_BYTES:
        raise AFEEventValidationError("event exceeds the 256 KiB limit", status_code=413)
    _check_complexity(event)
    if _contains_forbidden_secret_key(event):
        raise AFEEventValidationError("event contains a prohibited secret-bearing field", code="SECRET_FIELD_REJECTED")

    validator = Draft202012Validator(load_afe_event_schema(), format_checker=FormatChecker())
    errors = sorted(validator.iter_errors(event), key=lambda error: list(error.absolute_path))
    if errors:
        first = errors[0]
        location = ".".join(str(item) for item in first.absolute_path) or "$"
        raise AFEEventValidationError(f"event schema validation failed at {location}")

    if event["tenant_id"] != authenticated_tenant_id:
        raise AFEEventValidationError(
            "event tenant does not match the authenticated OLA API key",
            status_code=403,
            code="TENANT_SCOPE_MISMATCH",
        )
    event_type = event["event_type"]
    if event_type.startswith("execution.") or event_type not in _ALLOWED_EVENT_TYPES:
        raise AFEEventValidationError(
            "event type is not permitted for evidence-only ingress",
            status_code=403,
            code="EVENT_TYPE_NOT_PERMITTED",
        )
    execution = event.get("execution")
    if execution is not None:
        if not isinstance(execution, dict) or execution.get("state") not in _ALLOWED_EXECUTION_STATES:
            raise AFEEventValidationError(
                "execution authorization states are not accepted by evidence ingress",
                status_code=403,
                code="EXECUTION_AUTHORIZATION_NOT_ACCEPTED",
            )
        if execution.get("permit_ref") is not None:
            raise AFEEventValidationError(
                "execution permits must use the separate signed execution boundary",
                status_code=403,
                code="EXECUTION_PERMIT_NOT_ACCEPTED",
            )
    return event


def _check_complexity(value: Any) -> None:
    stack: list[tuple[Any, int]] = [(value, 0)]
    nodes = 0
    while stack:
        current, depth = stack.pop()
        nodes += 1
        if nodes > _MAX_EVENT_NODES:
            raise AFEEventValidationError("event contains too many JSON values", status_code=413, code="EVENT_TOO_COMPLEX")
        if depth > _MAX_EVENT_DEPTH:
            raise AFEEventValidationError("event JSON nesting exceeds the limit", status_code=413, code="EVENT_TOO_DEEP")
        if isinstance(current, dict):
            stack.extend((child, depth + 1) for child in current.values())
        elif isinstance(current, list):
            stack.extend((child, depth + 1) for child in current)


def _contains_forbidden_secret_key(value: Any) -> bool:
    if isinstance(value, dict):
        for key, child in value.items():
            normalized = re.sub(r"[^a-z0-9]", "", str(key).casefold())
            if normalized in _FORBIDDEN_SECRET_KEYS or _contains_forbidden_secret_key(child):
                return True
    elif isinstance(value, list):
        return any(_contains_forbidden_secret_key(item) for item in value)
    return False


def append_afe_event_atomic(
    tenant_id: str,
    event: dict[str, Any],
    idempotency_key: str,
) -> dict[str, Any]:
    """Append one event with tenant-level serialization and immutable retry semantics.

    Event ID and idempotency hash are checked while holding the same tenant lock
    used by the V4 writer. This prevents a concurrent retry from double-writing.
    The public producer identity is server-selected as tenant_api.
    """
    if not isinstance(idempotency_key, str) or not 16 <= len(idempotency_key) <= 128:
        raise AFEEventValidationError(
            "Idempotency-Key must contain 16..128 characters",
            status_code=400,
            code="IDEMPOTENCY_KEY_REQUIRED",
        )
    idempotency_hash = hashlib.sha256(idempotency_key.encode("utf-8")).hexdigest()
    if not _HEX_64.fullmatch(idempotency_hash):
        raise RuntimeError("failed to derive idempotency digest")
    event_to_store = copy.deepcopy(event)
    if isinstance(event_to_store.get("subject"), dict):
        claimed_idempotency_key = event_to_store["subject"].get("idempotency_key")
        if claimed_idempotency_key is not None:
            if not isinstance(claimed_idempotency_key, str) or not hmac.compare_digest(
                claimed_idempotency_key, idempotency_key
            ):
                raise AFEEventConflict("event subject idempotency_key does not match the request header")
            event_to_store["subject"].pop("idempotency_key", None)
            if not event_to_store["subject"]:
                event_to_store.pop("subject")
    event_text = canonical_json(event_to_store)
    event_hash = hashlib.sha256(event_text.encode("utf-8")).hexdigest()
    event_id = event_to_store["event_id"]
    payload = {
        "schema_version": "ola.afe.event.ingress.v1",
        "event_id": event_id,
        "event_sha256": event_hash,
        "idempotency_key_sha256": idempotency_hash,
        "event": event_to_store,
        "trust": {
            "tenant_api_key_authenticated": True,
            "original_producer_identity_verified": False,
            "decision_verified": False,
            "approval_verified": False,
            "sandbox_isolation_verified": False,
        },
        "received_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }

    record_type = "afe.event.received"
    with SessionLocal() as db:
        try:
            begin_write_transaction(db, tenant_id=tenant_id)
            existing_rows = db.scalars(
                select(EvidenceRecord)
                .where(
                    EvidenceRecord.tenant_id == tenant_id,
                    EvidenceRecord.record_type == record_type,
                )
                .order_by(EvidenceRecord.seq.asc())
            ).all()

            duplicate_row = None
            for row in existing_rows:
                try:
                    stored_payload = json.loads(row.payload_json)
                except (TypeError, ValueError) as exc:
                    raise RuntimeError("existing AFE evidence payload is invalid JSON") from exc
                if not isinstance(stored_payload, dict) or V4_META_KEY not in stored_payload:
                    raise RuntimeError("existing AFE evidence row has no V4 producer binding")
                metadata = stored_payload.get(V4_META_KEY)
                if (
                    not isinstance(metadata, dict)
                    or metadata.get("version") != 4
                    or metadata.get("record_type") != record_type
                    or metadata.get("producer") != "ola_runtime"
                ):
                    raise RuntimeError("existing AFE evidence row has invalid V4 producer binding")
                application_payload = dict(stored_payload)
                application_payload.pop(V4_META_KEY)
                if application_payload.get("schema_version") != "ola.afe.event.ingress.v1":
                    raise RuntimeError("existing AFE evidence row has an unexpected application schema")
                prior_event_id = application_payload.get("event_id")
                prior_idempotency_hash = application_payload.get("idempotency_key_sha256")
                prior_event_hash = application_payload.get("event_sha256")
                matches_event = prior_event_id == event_id
                matches_key = (
                    isinstance(prior_idempotency_hash, str)
                    and hmac.compare_digest(prior_idempotency_hash, idempotency_hash)
                )
                if not matches_event and not matches_key:
                    continue
                if matches_event and prior_event_hash == event_hash:
                    if duplicate_row is not None:
                        raise RuntimeError("duplicate AFE event IDs already exist in the tenant evidence chain")
                    duplicate_row = row
                    continue
                db.rollback()
                raise AFEEventConflict("event ID or Idempotency-Key was already used with different content")

            if duplicate_row is not None:
                result = {
                    "id": duplicate_row.id,
                    "tenant_id": duplicate_row.tenant_id,
                    "seq": duplicate_row.seq,
                    "record_hash": duplicate_row.record_hash,
                    "duplicate": True,
                }
                db.rollback()
                return result

            result = append_evidence_v4_locked(
                db,
                tenant_id,
                record_type,
                payload,
                producer_id="ola_runtime",
                deduplicate=False,
            )
            db.commit()
            return {
                "id": result["id"],
                "tenant_id": tenant_id,
                "seq": result["seq"],
                "record_hash": result["record_hash"],
                "duplicate": False,
            }
        except AFEEventConflict:
            raise
        except Exception:
            db.rollback()
            raise




def _unique_json_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def _reject_json_constant(value):
    raise ValueError("non-finite JSON number is not permitted")


def _parse_finite_json_float(value):
    parsed = float(value)
    if not math.isfinite(parsed):
        raise ValueError("non-finite JSON number is not permitted")
    return parsed


def _authenticate_afe_producer_api_key(raw_key: str) -> tuple[int, str, str] | None:
    """Authenticate the dedicated AFE producer role before consuming request bytes.

    The route handler repeats this check when it binds the event to the tenant.
    This early check exists solely to keep unauthenticated callers out of the
    body-buffering and strict-JSON parsing path.
    """
    if not isinstance(raw_key, str) or not raw_key:
        return 401, "API_KEY_INVALID", "API key is invalid"
    try:
        key_hash = api_key_fingerprint(raw_key)
    except ValueError:
        return 401, "API_KEY_INVALID", "API key is invalid"
    except RuntimeError:
        return 503, "API_KEY_AUTH_UNAVAILABLE", "API key authentication is temporarily unavailable"

    try:
        with SessionLocal() as db:
            key = db.scalar(select(ApiKey).where(ApiKey.key_hash == key_hash))
    except SQLAlchemyError:
        return 503, "API_KEY_AUTH_UNAVAILABLE", "API key authentication is temporarily unavailable"

    if key is None:
        return 401, "API_KEY_INVALID", "API key is invalid"
    if key.role != "afe_producer":
        return 403, "API_KEY_ROLE_FORBIDDEN", "API key role is not permitted for this endpoint"
    return None


class AFEEventRequestBodyMiddleware:
    """Bound and strictly parse only the dedicated AFE evidence-ingress route."""

    def __init__(self, app, *, max_body_bytes: int = 300 * 1024):
        if not isinstance(max_body_bytes, int) or isinstance(max_body_bytes, bool) or max_body_bytes < 1:
            raise ValueError("max_body_bytes must be a positive integer")
        self.app = app
        self.max_body_bytes = max_body_bytes

    async def _reject(self, send, status: int, code: str, message: str):
        body = json.dumps({"detail": message, "code": code}, separators=(",", ":")).encode("utf-8")
        await send({
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
                (b"cache-control", b"no-store"),
            ],
        })
        await send({"type": "http.response.body", "body": body, "more_body": False})

    async def __call__(self, scope, receive, send):
        if (
            scope.get("type") != "http"
            or scope.get("method") != "POST"
            or scope.get("path") != "/afe/events"
        ):
            await self.app(scope, receive, send)
            return

        headers: dict[bytes, list[bytes]] = {}
        for name, value in scope.get("headers", []):
            headers.setdefault(name.lower(), []).append(value)

        api_key_values = headers.get(b"x-api-key", [])
        if len(api_key_values) != 1:
            await self._reject(send, 401, "API_KEY_REQUIRED", "exactly one X-API-Key header is required")
            return
        try:
            raw_api_key = api_key_values[0].decode("ascii", errors="strict")
        except UnicodeDecodeError:
            await self._reject(send, 401, "API_KEY_INVALID", "API key is invalid")
            return

        auth_error = await asyncio.to_thread(_authenticate_afe_producer_api_key, raw_api_key)
        if auth_error is not None:
            status_code, error_code, message = auth_error
            await self._reject(send, status_code, error_code, message)
            return

        if len(headers.get(b"idempotency-key", [])) != 1:
            await self._reject(send, 400, "IDEMPOTENCY_KEY_REQUIRED", "exactly one Idempotency-Key header is required")
            return
        if headers.get(b"transfer-encoding"):
            await self._reject(send, 400, "TRANSFER_ENCODING_NOT_SUPPORTED", "chunked transfer encoding is not accepted")
            return
        if headers.get(b"expect"):
            await self._reject(send, 417, "EXPECTATION_NOT_SUPPORTED", "Expect headers are not supported")
            return
        if len(headers.get(b"content-type", [])) != 1:
            await self._reject(send, 415, "CONTENT_TYPE_REQUIRED", "exactly one Content-Type header is required")
            return
        content_type = headers[b"content-type"][0].decode("latin-1").split(";", 1)[0].strip().casefold()
        if content_type != "application/json":
            await self._reject(send, 415, "UNSUPPORTED_MEDIA_TYPE", "Content-Type must be application/json")
            return
        content_encoding = headers.get(b"content-encoding", [b"identity"])
        if len(content_encoding) > 1 or content_encoding[0].decode("latin-1").casefold() not in {"", "identity"}:
            await self._reject(send, 415, "UNSUPPORTED_CONTENT_ENCODING", "compressed request bodies are not accepted")
            return
        content_length = headers.get(b"content-length", [])
        if len(content_length) != 1:
            await self._reject(send, 411, "CONTENT_LENGTH_REQUIRED", "exactly one Content-Length header is required")
            return
        raw_length = content_length[0].decode("ascii", errors="ignore")
        if not raw_length or not raw_length.isdigit() or len(raw_length) > 9:
            await self._reject(send, 400, "INVALID_CONTENT_LENGTH", "Content-Length is invalid")
            return
        expected_length = int(raw_length)
        if expected_length < 1:
            await self._reject(send, 400, "EMPTY_BODY", "request body is required")
            return
        if expected_length > self.max_body_bytes:
            await self._reject(send, 413, "BODY_TOO_LARGE", "request body exceeds 300 KiB")
            return

        body = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            if message["type"] != "http.request":
                continue
            chunk = message.get("body", b"")
            if len(chunk) > self.max_body_bytes - len(body):
                await self._reject(send, 413, "BODY_TOO_LARGE", "request body exceeds 300 KiB")
                return
            body.extend(chunk)
            if not message.get("more_body", False):
                break
        if len(body) != expected_length:
            await self._reject(send, 400, "CONTENT_LENGTH_MISMATCH", "request body length does not match Content-Length")
            return
        try:
            json.loads(
                bytes(body).decode("utf-8", errors="strict"),
                object_pairs_hook=_unique_json_object,
                parse_constant=_reject_json_constant,
                parse_float=_parse_finite_json_float,
            )
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
            await self._reject(send, 400, "INVALID_JSON", "request body is not valid strict UTF-8 JSON")
            return

        delivered = False

        async def replay_bounded_body():
            nonlocal delivered
            if not delivered:
                delivered = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}
            return await receive()

        await self.app(scope, replay_bounded_body, send)



def afe_event_ingress_enabled() -> bool:
    return os.environ.get("OLA_AFE_EVENT_INGEST_ENABLED", "").casefold() in {"1", "true", "yes"}
