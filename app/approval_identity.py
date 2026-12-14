"""Fail-closed OIDC Subject verification foundation for OLA Human Gate."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import json
import os
import re
import threading
import time
from urllib.parse import urlsplit

import httpx
import jwt


class ApprovalIdentityError(Exception):
    """Identity token or configuration could not be verified."""


@dataclass(frozen=True)
class VerifiedSubject:
    issuer: str
    subject: str
    tenant_id: str
    acr: str | None = None
    amr: tuple[str, ...] = ()
    auth_time: int | None = None
    subject_fingerprint: str | None = None
    fingerprint_key_id: str | None = None
    session_fingerprint: str | None = None


@dataclass(frozen=True)
class _Config:
    issuer: str
    audience: str
    jwks_url: str
    tenant_claim: str
    allowed_hosts: frozenset[str]


_JWKS_CACHE: dict[str, tuple[float, dict]] = {}
_JWKS_CACHE_LOCK = threading.Lock()
_JWKS_CACHE_TTL = 300
_MAX_JWKS_BYTES = 65536
_MAX_JWKS_KEYS = 32
_MAX_TOKEN_BYTES = 8192


def _https_host(url: str, allowed_hosts: frozenset[str]) -> str:
    if not isinstance(url, str) or not url or len(url) > 512:
        raise ApprovalIdentityError("invalid OIDC URL configuration")
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError:
        raise ApprovalIdentityError("invalid OIDC URL configuration") from None
    host = (parsed.hostname or "").lower().rstrip(".")
    if (
        parsed.scheme != "https"
        or not host
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or port not in (None, 443)
        or host not in allowed_hosts
    ):
        raise ApprovalIdentityError("OIDC URL is outside the HTTPS host allowlist")
    return host


def _config(environ=None) -> _Config:
    env = os.environ if environ is None else environ
    issuer = env.get("OLA_APPROVAL_OIDC_ISSUER", "").strip()
    audience = env.get("OLA_APPROVAL_OIDC_AUDIENCE", "").strip()
    jwks_url = env.get("OLA_APPROVAL_OIDC_JWKS_URL", "").strip()
    raw_hosts = env.get("OLA_APPROVAL_OIDC_JWKS_HOST_ALLOWLIST", "")
    hosts = frozenset(h.strip().lower().rstrip(".") for h in raw_hosts.split(",") if h.strip())
    tenant_claim = env.get("OLA_APPROVAL_OIDC_TENANT_CLAIM", "ola_tenant_id").strip()

    if not issuer or not audience or not jwks_url or not hosts:
        raise ApprovalIdentityError("OIDC approval identity configuration is incomplete")
    if len(issuer) > 512 or len(audience) > 256 or any(ord(ch) < 32 for ch in issuer + audience):
        raise ApprovalIdentityError("OIDC issuer or audience configuration is invalid")
    for host in hosts:
        if not re.fullmatch(r"[a-z0-9.-]{1,253}", host) or "*" in host:
            raise ApprovalIdentityError("invalid OIDC host allowlist entry")
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", tenant_claim):
        raise ApprovalIdentityError("invalid tenant claim name")
    _https_host(issuer, hosts)
    _https_host(jwks_url, hosts)
    return _Config(issuer, audience, jwks_url, tenant_claim, hosts)


def _fetch_jwks(url: str) -> dict:
    """Fetch bounded JSON without redirects; URL is checked against allowlist first."""
    try:
        with httpx.Client(timeout=3.0, follow_redirects=False, trust_env=False) as client:
            with client.stream("GET", url) as response:
                if response.status_code != 200:
                    raise ApprovalIdentityError("JWKS endpoint did not return HTTP 200")
                declared = response.headers.get("content-length")
                if declared and int(declared) > _MAX_JWKS_BYTES:
                    raise ApprovalIdentityError("JWKS response exceeds size limit")
                chunks = []
                size = 0
                for chunk in response.iter_bytes():
                    size += len(chunk)
                    if size > _MAX_JWKS_BYTES:
                        raise ApprovalIdentityError("JWKS response exceeds size limit")
                    chunks.append(chunk)
                payload = json.loads(b"".join(chunks))
    except ApprovalIdentityError:
        raise
    except (httpx.HTTPError, ValueError):
        raise ApprovalIdentityError("JWKS fetch or parse failed") from None
    if not isinstance(payload, dict) or not isinstance(payload.get("keys"), list) or len(payload["keys"]) > _MAX_JWKS_KEYS:
        raise ApprovalIdentityError("JWKS document shape is invalid")
    return payload


def _get_jwks(url: str, *, force_refresh=False) -> dict:
    now = time.monotonic()
    with _JWKS_CACHE_LOCK:
        cached = _JWKS_CACHE.get(url)
        if not force_refresh and cached and now < cached[0]:
            return cached[1]
    payload = _fetch_jwks(url)
    with _JWKS_CACHE_LOCK:
        _JWKS_CACHE[url] = (time.monotonic() + _JWKS_CACHE_TTL, payload)
    return payload


def _key_for_kid(jwks: dict, kid: str):
    matches = [row for row in jwks["keys"] if isinstance(row, dict) and row.get("kid") == kid]
    if len(matches) != 1:
        return None
    row = matches[0]
    key_ops = row.get("key_ops")
    private_parameters = ("d", "p", "q", "dp", "dq", "qi", "oth")
    if (
        row.get("kty") != "RSA"
        or row.get("use") not in (None, "sig")
        or row.get("alg") not in (None, "RS256")
        or (key_ops is not None and key_ops != ["verify"])
        or any(name in row for name in private_parameters)
    ):
        return None
    try:
        key = jwt.PyJWK.from_dict(row, algorithm="RS256").key
        if getattr(key, "key_size", 0) < 2048:
            return None
        return key
    except (jwt.PyJWTError, TypeError, ValueError):
        return None


def verify_subject_token(
    token: str,
    *,
    environ=None,
    require_step_up: bool = False,
    now: int | None = None,
) -> VerifiedSubject:
    """Verify an OIDC subject and, optionally, fresh MFA/session context.

    Even when step-up is required this function does not resolve OLA membership
    or roles and does not authorize an approval. Those checks remain separate.
    """
    config = _config(environ)
    if not isinstance(token, str) or not token or not token.isascii() or len(token) > _MAX_TOKEN_BYTES:
        raise ApprovalIdentityError("invalid approval identity token")
    try:
        header = jwt.get_unverified_header(token)
    except jwt.PyJWTError:
        raise ApprovalIdentityError("invalid approval identity token") from None
    kid = header.get("kid")
    typ = header.get("typ")
    allowed_header_fields = {"alg", "kid", "typ"}
    if (
        set(header) - allowed_header_fields
        or (typ is not None and typ not in {"JWT", "application/jwt"})
        or header.get("alg") != "RS256"
        or not isinstance(kid, str)
        or not kid
        or len(kid) > 128
        or any(ord(ch) <= 32 or ord(ch) == 127 for ch in kid)
    ):
        raise ApprovalIdentityError("unsupported approval identity token header")

    jwks = _get_jwks(config.jwks_url)
    key = _key_for_kid(jwks, kid)
    if key is None:
        # One bounded refresh handles rotation or a stale cache; no retry loop.
        jwks = _get_jwks(config.jwks_url, force_refresh=True)
        key = _key_for_kid(jwks, kid)
    if key is None:
        raise ApprovalIdentityError("signing key not found or ambiguous")

    try:
        claims = jwt.decode(
            token,
            key,
            algorithms=["RS256"],
            issuer=config.issuer,
            audience=config.audience,
            options={"require": ["exp", "iat", "iss", "aud", "sub"]},
            leeway=0,
        )
    except jwt.PyJWTError:
        raise ApprovalIdentityError("approval identity token verification failed") from None

    subject = claims.get("sub")
    tenant_id = claims.get(config.tenant_claim)
    if (
        not isinstance(subject, str)
        or not subject
        or len(subject) > 256
        or any(ord(ch) < 32 for ch in subject)
        or not isinstance(tenant_id, str)
        or not tenant_id
        or len(tenant_id) > 128
        or any(ord(ch) < 32 for ch in tenant_id)
    ):
        raise ApprovalIdentityError("required approval identity claims are invalid")
    audience_claim = claims.get("aud")
    authorized_party = claims.get("azp")
    if isinstance(audience_claim, list) and len(audience_claim) > 1:
        if authorized_party != config.audience:
            raise ApprovalIdentityError("approval identity authorized-party claim is missing or invalid")
    elif authorized_party is not None and authorized_party != config.audience:
        raise ApprovalIdentityError("approval identity authorized-party claim is invalid")

    if type(require_step_up) is not bool:
        raise ApprovalIdentityError("Human Gate step-up requirement must be an explicit boolean")
    if not require_step_up:
        return VerifiedSubject(config.issuer, subject, tenant_id)

    env = os.environ if environ is None else environ
    allowed_acr = {
        item.strip()
        for item in env.get("OLA_APPROVAL_ALLOWED_ACR", "").split(",")
        if item.strip()
    }
    required_amr = {
        item.strip()
        for item in env.get("OLA_APPROVAL_REQUIRED_AMR", "").split(",")
        if item.strip()
    }
    key_hex = env.get("OLA_APPROVAL_IDENTITY_FINGERPRINT_KEY_HEX", "").strip()
    fingerprint_key_id = env.get("OLA_APPROVAL_IDENTITY_FINGERPRINT_KEY_ID", "").strip()
    if not allowed_acr or not required_amr or not key_hex or not fingerprint_key_id:
        raise ApprovalIdentityError("Human Gate step-up policy or fingerprint key is not configured")
    if (
        len(fingerprint_key_id) > 128
        or not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", fingerprint_key_id)
    ):
        raise ApprovalIdentityError("Human Gate fingerprint key id is invalid")
    try:
        fingerprint_key = bytes.fromhex(key_hex)
    except ValueError:
        raise ApprovalIdentityError("Human Gate fingerprint key configuration is invalid") from None
    if len(fingerprint_key) < 32:
        raise ApprovalIdentityError("Human Gate fingerprint key must contain at least 32 bytes")

    try:
        max_age = int(env.get("OLA_APPROVAL_MAX_AUTH_AGE_SECONDS", "300"))
    except (TypeError, ValueError):
        raise ApprovalIdentityError("Human Gate authentication age policy is invalid") from None
    if not 1 <= max_age <= 300:
        raise ApprovalIdentityError("Human Gate authentication age must be from 1 to 300 seconds")

    acr = claims.get("acr")
    amr = claims.get("amr")
    auth_time = claims.get("auth_time")
    sid = claims.get("sid")
    current_time = int(time.time()) if now is None else now
    if not isinstance(current_time, int) or isinstance(current_time, bool) or current_time <= 0:
        raise ApprovalIdentityError("Human Gate validation clock is invalid")
    if not isinstance(acr, str) or acr not in allowed_acr:
        raise ApprovalIdentityError("approval identity does not meet the configured ACR policy")
    if (
        not isinstance(amr, list)
        or not amr
        or any(
            not isinstance(item, str)
            or not item
            or len(item) > 64
            or any(ord(char) < 32 for char in item)
            for item in amr
        )
        or len(set(amr)) != len(amr)
        or not required_amr.issubset(set(amr))
    ):
        raise ApprovalIdentityError("approval identity does not meet the configured AMR policy")
    if (
        not isinstance(auth_time, int)
        or isinstance(auth_time, bool)
        or auth_time <= 0
        or auth_time > current_time
        or current_time - auth_time > max_age
    ):
        raise ApprovalIdentityError("approval identity step-up authentication is stale or invalid")
    if (
        not isinstance(sid, str)
        or not sid
        or len(sid) > 256
        or any(ord(char) < 32 or ord(char) == 127 for char in sid)
    ):
        raise ApprovalIdentityError("approval identity session binding is missing or invalid")

    try:
        from .approval_contract_v1 import ApprovalContractError, oidc_subject_fingerprint
        subject_fp = oidc_subject_fingerprint(
            fingerprint_key,
            fingerprint_key_id,
            tenant_id,
            config.issuer,
            subject,
        )["value"]
    except (ApprovalContractError, ValueError, TypeError):
        raise ApprovalIdentityError("approval identity tenant or fingerprint binding is invalid") from None

    def _frame(value: str) -> bytes:
        encoded = value.encode("utf-8")
        return len(encoded).to_bytes(4, "big") + encoded

    session_material = (
        b"OLA-APPROVAL-SESSION-FINGERPRINT\x00v1\x00"
        + _frame(tenant_id)
        + _frame(config.issuer)
        + _frame(subject)
        + _frame(sid)
    )
    session_fingerprint = hmac.new(
        fingerprint_key,
        session_material,
        hashlib.sha256,
    ).hexdigest()

    return VerifiedSubject(
        config.issuer,
        subject,
        tenant_id,
        acr=acr,
        amr=tuple(amr),
        auth_time=auth_time,
        subject_fingerprint=subject_fp,
        fingerprint_key_id=fingerprint_key_id,
        session_fingerprint=session_fingerprint,
    )