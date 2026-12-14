import base64
import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from app import approval_identity as ai


@pytest.fixture
def keypair():
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = private.public_key().public_numbers()

    def b64int(value):
        raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")

    jwk = {
        "kty": "RSA",
        "kid": "step-up-kid",
        "use": "sig",
        "alg": "RS256",
        "n": b64int(public.n),
        "e": b64int(public.e),
    }
    return private, jwk


@pytest.fixture
def env():
    return {
        "OLA_APPROVAL_OIDC_ISSUER": "https://id.example.test/issuer",
        "OLA_APPROVAL_OIDC_AUDIENCE": "ola-api",
        "OLA_APPROVAL_OIDC_JWKS_URL": "https://id.example.test/issuer/jwks",
        "OLA_APPROVAL_OIDC_JWKS_HOST_ALLOWLIST": "id.example.test",
        "OLA_APPROVAL_OIDC_TENANT_CLAIM": "ola_tenant_id",
        "OLA_APPROVAL_ALLOWED_ACR": "urn:ola:loa:2",
        "OLA_APPROVAL_REQUIRED_AMR": "webauthn,otp",
        "OLA_APPROVAL_IDENTITY_FINGERPRINT_KEY_HEX": "ab" * 32,
        "OLA_APPROVAL_IDENTITY_FINGERPRINT_KEY_ID": "ola-identity-fp-v1",
        "OLA_APPROVAL_MAX_AUTH_AGE_SECONDS": "300",
    }


TENANT = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"


def make_token(private_key, *, now=None, **overrides):
    issued = int(time.time()) if now is None else now
    claims = {
        "iss": "https://id.example.test/issuer",
        "aud": "ola-api",
        "sub": "human-reviewer-01",
        "ola_tenant_id": TENANT,
        "iat": issued,
        "exp": issued + 120,
        "auth_time": issued - 20,
        "acr": "urn:ola:loa:2",
        "amr": ["webauthn", "otp"],
        "sid": "opaque-idp-session-unique-01",
    }
    claims.update(overrides)
    return jwt.encode(claims, private_key, algorithm="RS256", headers={"kid": "step-up-kid"})


def mock_jwks(monkeypatch, jwk):
    monkeypatch.setattr(ai, "_get_jwks", lambda url, force_refresh=False: {"keys": [jwk]})


def test_fresh_mfa_token_returns_verified_step_up_context(monkeypatch, env, keypair):
    private_key, jwk = keypair
    mock_jwks(monkeypatch, jwk)
    now = int(time.time())
    result = ai.verify_subject_token(
        make_token(private_key, now=now),
        environ=env,
        require_step_up=True,
        now=now,
    )
    assert result.subject == "human-reviewer-01"
    assert result.tenant_id == TENANT
    assert result.acr == "urn:ola:loa:2"
    assert result.amr == ("webauthn", "otp")
    assert result.auth_time == now - 20
    assert result.subject_fingerprint
    assert result.fingerprint_key_id == "ola-identity-fp-v1"
    assert len(result.session_fingerprint) == 64
    assert result.session_fingerprint != "opaque-idp-session-unique-01"


def test_session_fingerprint_is_stable_and_bound_to_sid(monkeypatch, env, keypair):
    private_key, jwk = keypair
    mock_jwks(monkeypatch, jwk)
    now = int(time.time())
    first = ai.verify_subject_token(
        make_token(private_key, now=now),
        environ=env,
        require_step_up=True,
        now=now,
    )
    second = ai.verify_subject_token(
        make_token(private_key, now=now),
        environ=env,
        require_step_up=True,
        now=now,
    )
    other_session = ai.verify_subject_token(
        make_token(private_key, now=now, sid="different-session-id"),
        environ=env,
        require_step_up=True,
        now=now,
    )
    assert first.session_fingerprint == second.session_fingerprint
    assert first.subject_fingerprint == second.subject_fingerprint
    assert first.session_fingerprint != other_session.session_fingerprint


@pytest.mark.parametrize("override", [
    {"auth_time": None},
    {"auth_time": True},
    {"auth_time": "future"},
    {"auth_time": int(time.time()) - 301},
    {"acr": "urn:ola:loa:1"},
    {"amr": ["pwd"]},
    {"amr": ["webauthn", "webauthn"]},
    {"amr": "webauthn"},
    {"sid": ""},
])
def test_invalid_or_stale_step_up_claims_fail_closed(monkeypatch, env, keypair, override):
    private_key, jwk = keypair
    mock_jwks(monkeypatch, jwk)
    now = int(time.time())
    changes = dict(override)
    if changes.get("auth_time") == "future":
        changes["auth_time"] = now + 1
    with pytest.raises(ai.ApprovalIdentityError):
        ai.verify_subject_token(
            make_token(private_key, now=now, **changes),
            environ=env,
            require_step_up=True,
            now=now,
        )


def test_step_up_requires_explicit_policy_and_fingerprint_key(monkeypatch, env, keypair):
    private_key, jwk = keypair
    mock_jwks(monkeypatch, jwk)
    now = int(time.time())
    for name in (
        "OLA_APPROVAL_ALLOWED_ACR",
        "OLA_APPROVAL_REQUIRED_AMR",
        "OLA_APPROVAL_IDENTITY_FINGERPRINT_KEY_HEX",
        "OLA_APPROVAL_IDENTITY_FINGERPRINT_KEY_ID",
    ):
        incomplete = dict(env)
        incomplete.pop(name)
        with pytest.raises(ai.ApprovalIdentityError):
            ai.verify_subject_token(
                make_token(private_key, now=now),
                environ=incomplete,
                require_step_up=True,
                now=now,
            )


def test_step_up_rejects_bad_fingerprint_key_and_unbounded_age_policy(monkeypatch, env, keypair):
    private_key, jwk = keypair
    mock_jwks(monkeypatch, jwk)
    now = int(time.time())
    for changes in (
        {"OLA_APPROVAL_IDENTITY_FINGERPRINT_KEY_HEX": "not-hex"},
        {"OLA_APPROVAL_IDENTITY_FINGERPRINT_KEY_HEX": "ab" * 16},
        {"OLA_APPROVAL_MAX_AUTH_AGE_SECONDS": "301"},
        {"OLA_APPROVAL_MAX_AUTH_AGE_SECONDS": "not-an-int"},
    ):
        invalid = dict(env)
        invalid.update(changes)
        with pytest.raises(ai.ApprovalIdentityError):
            ai.verify_subject_token(
                make_token(private_key, now=now),
                environ=invalid,
                require_step_up=True,
                now=now,
            )


@pytest.mark.parametrize("audience,azp", [
    (["ola-api", "other-api"], None),
    (["ola-api", "other-api"], "other-api"),
])
def test_multiple_audiences_require_matching_authorized_party(monkeypatch, env, keypair, audience, azp):
    private_key, jwk = keypair
    mock_jwks(monkeypatch, jwk)
    now = int(time.time())
    claims = {"aud": audience}
    if azp is not None:
        claims["azp"] = azp
    with pytest.raises(ai.ApprovalIdentityError, match="authorized-party"):
        ai.verify_subject_token(
            make_token(private_key, now=now, **claims),
            environ=env,
            require_step_up=True,
            now=now,
        )


def test_multiple_audiences_with_correct_authorized_party_are_accepted(monkeypatch, env, keypair):
    private_key, jwk = keypair
    mock_jwks(monkeypatch, jwk)
    now = int(time.time())
    result = ai.verify_subject_token(
        make_token(private_key, now=now, aud=["ola-api", "other-api"], azp="ola-api"),
        environ=env,
        require_step_up=True,
        now=now,
    )
    assert result.acr == "urn:ola:loa:2"


def test_legacy_verification_does_not_infer_roles_from_claims(monkeypatch, env, keypair):
    private_key, jwk = keypair
    mock_jwks(monkeypatch, jwk)
    now = int(time.time())
    result = ai.verify_subject_token(
        make_token(private_key, now=now, role="admin", groups=["admins"]),
        environ=env,
        now=now,
    )
    assert result.subject == "human-reviewer-01"
    assert result.acr is None
    assert result.amr == ()
    assert not hasattr(result, "role")



def test_step_up_flag_must_be_an_explicit_boolean(monkeypatch, env, keypair):
    private_key, jwk = keypair
    mock_jwks(monkeypatch, jwk)
    with pytest.raises(ai.ApprovalIdentityError, match="explicit boolean"):
        ai.verify_subject_token(
            make_token(private_key),
            environ=env,
            require_step_up="yes",
        )
