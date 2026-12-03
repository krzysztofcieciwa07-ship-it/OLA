"""Fail-closed OLA client for the Vantage read-only decision API.

Vantage returns a policy opinion only. This module never authorizes an effect.
OLA's own ExecutionSafetyGate, Human Gate, evidence store and execution worker
remain authoritative for any side effect.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import ipaddress
import json
import math
import os
import re
from urllib.parse import urlsplit
import uuid

import httpx


MAX_TASK_CHARS = 32_768
MAX_TASK_BYTES = 48 * 1024
MAX_RESPONSE_BYTES = 64 * 1024
_COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
_TOKEN_RE = re.compile(r"^[\x21-\x7e]{32,512}$")
_HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_TASK_TYPES = frozenset({"research", "risk", "compliance", "security", "data"})
_DECISIONS = frozenset({"ALLOW", "HUMAN_APPROVAL", "BLOCK"})
_RESPONSE_KEYS = frozenset({
    "schema",
    "request_id",
    "runtime_commit",
    "task_sha256",
    "task_type",
    "source_class",
    "source_classification",
    "agent",
    "detector_score",
    "synthetic_stability_score",
    "incident_score",
    "decision",
    "effect_authorization",
    "audit",
})


class VantageAdapterError(RuntimeError):
    """Vantage could not provide a response that OLA can safely bind."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class VantageEvaluation:
    request_id: str
    runtime_commit: str
    task_sha256: str
    task_type: str
    source_class: str
    decision: str
    agent: str
    detector_score: float
    synthetic_stability_score: float
    incident_score: float
    effect_authorization: str = "NONE"

    def as_evidence(self, route: str) -> dict:
        """Return metadata only; never persist the user's raw task or API token."""
        return {
            "route": route,
            "status": "VERIFIED",
            "request_id": self.request_id,
            "runtime_commit": self.runtime_commit,
            "task_sha256": self.task_sha256,
            "task_type": self.task_type,
            "source_class": self.source_class,
            "decision": self.decision,
            "agent": self.agent,
            "detector_score": self.detector_score,
            "synthetic_stability_score": self.synthetic_stability_score,
            "incident_score": self.incident_score,
            "effect_authorization": self.effect_authorization,
        }


def _enabled() -> bool:
    raw = os.getenv("OLA_VANTAGE_ENABLED", "0").strip()
    if raw == "0":
        return False
    if raw == "1":
        return True
    raise VantageAdapterError("configuration")


def _normalize_allowlist(raw: str) -> frozenset[str]:
    hosts = set()
    for item in raw.split(","):
        host = item.strip().lower().rstrip(".")
        if not host:
            continue
        if "*" in host or ".." in host:
            raise VantageAdapterError("configuration")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            if not _HOST_RE.fullmatch(host):
                raise VantageAdapterError("configuration")
        hosts.add(host)
    return frozenset(hosts)


def _validated_base_url(raw_url: str, allowed_hosts: frozenset[str]) -> str:
    if (
        not isinstance(raw_url, str)
        or not raw_url
        or len(raw_url) > 512
        or any(ord(char) < 33 or ord(char) == 127 for char in raw_url)
    ):
        raise VantageAdapterError("configuration")
    try:
        parsed = urlsplit(raw_url)
        host = (parsed.hostname or "").lower().rstrip(".")
        port = parsed.port
    except ValueError:
        raise VantageAdapterError("configuration") from None

    if (
        not host
        or not parsed.netloc
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or parsed.path not in ("", "/")
        or parsed.scheme not in {"https", "http"}
        or (port is not None and not 1 <= port <= 65535)
    ):
        raise VantageAdapterError("configuration")

    try:
        loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = host == "localhost"

    if parsed.scheme == "http" and not loopback:
        raise VantageAdapterError("configuration")
    if not loopback:
        if parsed.scheme != "https" or port not in (None, 443):
            raise VantageAdapterError("configuration")
        if host not in allowed_hosts:
            raise VantageAdapterError("configuration")
    return raw_url.rstrip("/")


def _settings() -> tuple[str, str, str]:
    token = os.getenv("OLA_VANTAGE_API_TOKEN", "")
    expected_commit = os.getenv("OLA_VANTAGE_EXPECTED_COMMIT", "").strip().lower()
    raw_url = os.getenv("OLA_VANTAGE_API_URL", "").strip()
    allowlist = _normalize_allowlist(os.getenv("OLA_VANTAGE_ALLOWED_HOSTS", ""))
    if not _TOKEN_RE.fullmatch(token) or not _COMMIT_RE.fullmatch(expected_commit):
        raise VantageAdapterError("configuration")
    return _validated_base_url(raw_url, allowlist), token, expected_commit


def _valid_score(value: object) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(float(value))
        and 0.0 <= float(value) <= 100.0
    )


def _validate_response(
    payload: object,
    *,
    task_text: str,
    task_type: str,
    expected_commit: str,
) -> VantageEvaluation:
    if not isinstance(payload, dict) or set(payload) != _RESPONSE_KEYS:
        raise VantageAdapterError("invalid_response")
    if payload.get("schema") != "vantage-evaluation-response/v1":
        raise VantageAdapterError("invalid_response")

    request_id = payload.get("request_id")
    try:
        canonical_request_id = str(uuid.UUID(request_id))
    except (ValueError, TypeError, AttributeError):
        raise VantageAdapterError("invalid_response") from None
    if request_id != canonical_request_id:
        raise VantageAdapterError("invalid_response")

    expected_task_sha = hashlib.sha256(task_text.encode("utf-8")).hexdigest()
    runtime_commit = payload.get("runtime_commit")
    task_sha256 = payload.get("task_sha256")
    if runtime_commit != expected_commit or not _COMMIT_RE.fullmatch(str(runtime_commit)):
        raise VantageAdapterError("source_commit_mismatch")
    if (
        not isinstance(task_sha256, str)
        or not _SHA256_RE.fullmatch(task_sha256)
        or not hmac.compare_digest(task_sha256, expected_task_sha)
    ):
        raise VantageAdapterError("task_digest_mismatch")
    if payload.get("task_type") != task_type:
        raise VantageAdapterError("invalid_response")
    if payload.get("source_class") != "anonymous_tool":
        raise VantageAdapterError("invalid_response")
    if payload.get("source_classification") != "server_assigned_conservative_default":
        raise VantageAdapterError("invalid_response")
    if payload.get("effect_authorization") != "NONE":
        raise VantageAdapterError("effect_authorization_not_none")

    decision = payload.get("decision")
    agent = payload.get("agent")
    if decision not in _DECISIONS or not isinstance(agent, str) or not agent or len(agent) > 80:
        raise VantageAdapterError("invalid_response")
    if any(ord(char) < 32 or ord(char) == 127 for char in agent):
        raise VantageAdapterError("invalid_response")

    for key in ("detector_score", "synthetic_stability_score", "incident_score"):
        if not _valid_score(payload.get(key)):
            raise VantageAdapterError("invalid_response")

    audit = payload.get("audit")
    if (
        not isinstance(audit, list)
        or len(audit) > 64
        or any(not isinstance(item, str) or len(item) > 256 for item in audit)
    ):
        raise VantageAdapterError("invalid_response")

    return VantageEvaluation(
        request_id=request_id,
        runtime_commit=runtime_commit,
        task_sha256=task_sha256,
        task_type=task_type,
        source_class="anonymous_tool",
        decision=decision,
        agent=agent,
        detector_score=float(payload["detector_score"]),
        synthetic_stability_score=float(payload["synthetic_stability_score"]),
        incident_score=float(payload["incident_score"]),
        effect_authorization="NONE",
    )


def evaluate_vantage(task_text: str, task_type: str = "research") -> VantageEvaluation | None:
    """Return a validated decision, None when disabled, or fail closed.

    The request carries no source label and no tenant identifier. Vantage must
    classify it as anonymous_tool. OLA never treats Vantage ALLOW as authority
    to execute: its own decision and human-approval boundaries still apply.
    """
    if not _enabled():
        return None
    if (
        not isinstance(task_text, str)
        or not task_text.strip()
        or len(task_text) > MAX_TASK_CHARS
        or len(task_text.encode("utf-8")) > MAX_TASK_BYTES
        or task_type not in _TASK_TYPES
    ):
        raise VantageAdapterError("invalid_input")

    base_url, token, expected_commit = _settings()
    request_body = {"task_text": task_text, "task_type": task_type}
    try:
        timeout = httpx.Timeout(6.0, connect=2.0, write=2.0, pool=2.0)
        with httpx.Client(
            timeout=timeout,
            follow_redirects=False,
            trust_env=False,
            verify=True,
        ) as client:
            response = client.post(
                base_url + "/v1/evaluate",
                headers={"Authorization": "Bearer " + token, "Accept": "application/json"},
                json=request_body,
            )
        if response.status_code != 200:
            raise VantageAdapterError("http_status")
        content_type = response.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        if content_type != "application/json" or len(response.content) > MAX_RESPONSE_BYTES:
            raise VantageAdapterError("invalid_response")
        try:
            payload = response.json()
        except (ValueError, json.JSONDecodeError):
            raise VantageAdapterError("invalid_response") from None
    except VantageAdapterError:
        raise
    except (httpx.HTTPError, TimeoutError, OSError):
        raise VantageAdapterError("transport") from None

    return _validate_response(
        payload,
        task_text=task_text,
        task_type=task_type,
        expected_commit=expected_commit,
    )
