import base64

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app import revolut_merchant
from app.hashchain import is_privileged_type
from app.igor_evidence_verifier import is_privileged_type as igor_is_privileged_type
from app.evidence_v4 import _is_privileged as v4_is_privileged_type


FIXED_TIMESTAMP = "1783616701644"


def _new_test_signing_key():
    """Generate an ephemeral key; never commit a private test key to the repository."""
    private_key = Ed25519PrivateKey.generate()
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    return private_key, pem


def _verify_test_signature(private_key, signature, message):
    private_key.public_key().verify(
        base64.b64decode(signature, validate=True),
        message.encode("utf-8"),
    )


def test_revolut_api_signature_produces_a_valid_ed25519_get_signature():
    private_key, pem = _new_test_signing_key()
    signature = revolut_merchant.build_revolut_api_signature(
        FIXED_TIMESTAMP, "GET", "/api/1.0/team-members", "", None, pem
    )
    _verify_test_signature(
        private_key, signature, FIXED_TIMESTAMP + "GET" + "/api/1.0/team-members"
    )


def test_revolut_api_signature_produces_a_valid_ed25519_post_signature():
    private_key, pem = _new_test_signing_key()
    body = b'{"code":"123","name":"Office supplies"}'
    signature = revolut_merchant.build_revolut_api_signature(
        FIXED_TIMESTAMP, "POST", "/api/1.0/accounting-categories", "", body, pem
    )
    _verify_test_signature(
        private_key, signature,
        FIXED_TIMESTAMP + "POST" + "/api/1.0/accounting-categories" + body.decode("utf-8")
    )


@pytest.mark.parametrize(
    "timestamp,method,path,query,body",
    [
        ("178361670164", "GET", "/api/orders", "", None),
        (FIXED_TIMESTAMP, "get", "/api/orders", "", None),
        (FIXED_TIMESTAMP, "GET", "https://merchant.revolut.com/api/orders", "", None),
        (FIXED_TIMESTAMP, "GET", "/api/orders?limit=1", "", None),
        (FIXED_TIMESTAMP, "GET", "/api/orders", "?limit=1", None),
    ],
)
def test_revolut_api_signature_rejects_malformed_components(
    timestamp, method, path, query, body
):
    _, pem = _new_test_signing_key()
    with pytest.raises((ValueError, UnicodeDecodeError)):
        revolut_merchant.build_revolut_api_signature(
            timestamp, method, path, query, body, pem
        )


def test_revolut_api_signature_rejects_non_utf8_body():
    _, pem = _new_test_signing_key()
    with pytest.raises(UnicodeDecodeError):
        revolut_merchant.build_revolut_api_signature(
            FIXED_TIMESTAMP, "POST", "/api/orders", "", b"\xff", pem
        )


def test_revolut_checkout_configuration_fails_closed_without_webhook_secret(monkeypatch):
    monkeypatch.setenv("REVOLUT_ENVIRONMENT", "sandbox")
    monkeypatch.setenv("REVOLUT_MERCHANT_API_KEY", "merchant-api-key")
    monkeypatch.setenv("REVOLUT_API_SIGNING_REQUIRED", "false")
    monkeypatch.delenv("REVOLUT_API_SIGNING_PRIVATE_KEY_PEM", raising=False)
    monkeypatch.delenv("REVOLUT_WEBHOOK_SECRET", raising=False)
    monkeypatch.delenv("REVOLUT_WEBHOOK_SECRET_PREVIOUS", raising=False)
    monkeypatch.delenv("REVOLUT_WEBHOOK_SECRETS", raising=False)
    monkeypatch.setenv("OLA_REVOLUT_AMOUNT_MINOR", "9900")
    monkeypatch.setenv("OLA_REVOLUT_CURRENCY", "EUR")

    with pytest.raises(RuntimeError, match="REVOLUT_WEBHOOK_SECRET"):
        revolut_merchant.validate_revolut_configuration()


def _configure_revolut_webhook_registration(monkeypatch, **overrides):
    webhook_id = "123e4567-e89b-12d3-a456-426614174000"
    expected_url = "https://ola.example/revolut/webhook"
    registration = {
        "id": webhook_id,
        "url": expected_url,
        "events": [
            "ORDER_COMPLETED",
            "ORDER_AUTHORISED",
            "ORDER_PAYMENT_DECLINED",
            "ORDER_PAYMENT_FAILED",
            "ORDER_CANCELLED",
            "ORDER_FAILED",
        ],
        "signing_secret": "sandbox-webhook-secret",
    }
    registration.update(overrides)
    monkeypatch.setenv("REVOLUT_WEBHOOK_ID", webhook_id)
    monkeypatch.setenv("OLA_PUBLIC_BASE_URL", "https://ola.example")
    monkeypatch.setenv("REVOLUT_WEBHOOK_SECRET", "sandbox-webhook-secret")
    monkeypatch.setattr(
        revolut_merchant,
        "_api_request",
        lambda method, path: registration if (
            method == "GET" and path == f"/api/webhooks/{webhook_id}"
        ) else pytest.fail(f"unexpected Revolut API request: {method} {path}"),
    )
    return registration


@pytest.mark.parametrize(
    ("environment", "checkout_url"),
    [
        ("sandbox", "https://sandbox-checkout.revolut.com/payment-link/test-token"),
        ("production", "https://checkout.revolut.com/payment-link/test-token"),
    ],
)
def test_revolut_checkout_url_accepts_only_environment_host(environment, checkout_url):
    assert revolut_merchant._validate_revolut_checkout_url(
        checkout_url, environment=environment,
    ) == checkout_url


@pytest.mark.parametrize(
    ("environment", "checkout_url"),
    [
        ("sandbox", "https://checkout.revolut.com/payment-link/test-token"),
        ("production", "https://sandbox-checkout.revolut.com/payment-link/test-token"),
        ("sandbox", "https://checkout.revolut.com.evil.example/payment-link/token"),
        ("sandbox", "https://user@ sandbox-checkout.revolut.com/payment-link/token"),
        ("sandbox", "http://sandbox-checkout.revolut.com/payment-link/token"),
        ("sandbox", "https://sandbox-checkout.revolut.com:444/payment-link/token"),
        ("sandbox", "https://sandbox-checkout.revolut.com.evil.example/payment-link/token"),
    ],
)
def test_revolut_checkout_url_rejects_foreign_or_malformed_host(environment, checkout_url):
    with pytest.raises(RuntimeError, match="checkout URL"):
        revolut_merchant._validate_revolut_checkout_url(
            checkout_url, environment=environment,
        )


def test_revolut_checkout_configuration_accepts_verified_webhook_registration(monkeypatch):
    monkeypatch.setenv("REVOLUT_ENVIRONMENT", "sandbox")
    monkeypatch.setenv("REVOLUT_MERCHANT_API_KEY", "merchant-api-key")
    monkeypatch.setenv("REVOLUT_API_SIGNING_REQUIRED", "false")
    monkeypatch.delenv("REVOLUT_API_SIGNING_PRIVATE_KEY_PEM", raising=False)
    monkeypatch.setenv("OLA_REVOLUT_AMOUNT_MINOR", "9900")
    monkeypatch.setenv("OLA_REVOLUT_CURRENCY", "EUR")
    _configure_revolut_webhook_registration(monkeypatch)

    assert revolut_merchant.validate_revolut_configuration() == (9900, "EUR")


@pytest.mark.parametrize(
    ("overrides", "error"),
    [
        ({"url": "https://attacker.example/revolut/webhook"}, "URL or required event"),
        ({"events": ["ORDER_COMPLETED"]}, "URL or required event"),
        ({"signing_secret": "different-secret"}, "does not match"),
    ],
)
def test_revolut_checkout_rejects_mismatched_registered_webhook(monkeypatch, overrides, error):
    monkeypatch.setenv("REVOLUT_ENVIRONMENT", "sandbox")
    monkeypatch.setenv("REVOLUT_MERCHANT_API_KEY", "merchant-api-key")
    monkeypatch.setenv("REVOLUT_API_SIGNING_REQUIRED", "false")
    monkeypatch.setenv("OLA_REVOLUT_AMOUNT_MINOR", "9900")
    monkeypatch.setenv("OLA_REVOLUT_CURRENCY", "EUR")
    _configure_revolut_webhook_registration(monkeypatch, **overrides)

    with pytest.raises(RuntimeError, match=error):
        revolut_merchant.validate_revolut_configuration()


def test_revolut_checkout_rejects_missing_webhook_registration_id(monkeypatch):
    monkeypatch.setenv("REVOLUT_ENVIRONMENT", "sandbox")
    monkeypatch.setenv("REVOLUT_MERCHANT_API_KEY", "merchant-api-key")
    monkeypatch.setenv("REVOLUT_API_SIGNING_REQUIRED", "false")
    monkeypatch.setenv("REVOLUT_WEBHOOK_SECRET", "sandbox-webhook-secret")
    monkeypatch.setenv("OLA_PUBLIC_BASE_URL", "https://ola.example")
    monkeypatch.delenv("REVOLUT_WEBHOOK_ID", raising=False)
    monkeypatch.setenv("OLA_REVOLUT_AMOUNT_MINOR", "9900")
    monkeypatch.setenv("OLA_REVOLUT_CURRENCY", "EUR")

    with pytest.raises(RuntimeError, match="REVOLUT_WEBHOOK_ID"):
        revolut_merchant.validate_revolut_configuration()


def test_revolut_signing_policy_is_explicit_in_production(monkeypatch):
    monkeypatch.setenv("REVOLUT_ENVIRONMENT", "production")
    monkeypatch.setenv("REVOLUT_LIVE_PAYMENTS_ENABLED", "true")
    monkeypatch.setenv("REVOLUT_MERCHANT_API_KEY", "merchant-api-key")
    monkeypatch.delenv("REVOLUT_API_SIGNING_REQUIRED", raising=False)
    monkeypatch.delenv("REVOLUT_API_SIGNING_PRIVATE_KEY_PEM", raising=False)
    with pytest.raises(RuntimeError, match="REVOLUT_API_SIGNING_REQUIRED"):
        revolut_merchant.validate_revolut_configuration()


def test_revolut_signing_required_fails_closed_without_private_key(monkeypatch):
    monkeypatch.setenv("REVOLUT_ENVIRONMENT", "sandbox")
    monkeypatch.setenv("REVOLUT_MERCHANT_API_KEY", "merchant-api-key")
    monkeypatch.setenv("REVOLUT_API_SIGNING_REQUIRED", "true")
    monkeypatch.delenv("REVOLUT_API_SIGNING_PRIVATE_KEY_PEM", raising=False)
    with pytest.raises(RuntimeError, match="REVOLUT_API_SIGNING_PRIVATE_KEY_PEM is missing"):
        revolut_merchant.validate_revolut_configuration()


def test_revolut_unsigned_api_key_rejects_configured_signing_private_key(monkeypatch):
    _, pem = _new_test_signing_key()
    monkeypatch.setenv("REVOLUT_ENVIRONMENT", "sandbox")
    monkeypatch.setenv("REVOLUT_API_SIGNING_REQUIRED", "false")
    monkeypatch.setenv("REVOLUT_API_SIGNING_PRIVATE_KEY_PEM", pem)
    with pytest.raises(RuntimeError, match="signing key is configured"):
        revolut_merchant._api_signing_settings("sandbox")


def test_revolut_configuration_rejects_non_ed25519_private_key(monkeypatch):
    # A syntactically valid PEM containing an RSA key cannot be used for Revolut Ed25519 signing.
    from cryptography.hazmat.primitives.asymmetric import rsa

    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_pem = rsa_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    monkeypatch.setenv("REVOLUT_ENVIRONMENT", "sandbox")
    monkeypatch.setenv("REVOLUT_MERCHANT_API_KEY", "merchant-api-key")
    monkeypatch.setenv("REVOLUT_API_SIGNING_REQUIRED", "true")
    monkeypatch.setenv("REVOLUT_API_SIGNING_PRIVATE_KEY_PEM", rsa_pem)
    monkeypatch.setenv("OLA_REVOLUT_AMOUNT_MINOR", "9900")
    monkeypatch.setenv("OLA_REVOLUT_CURRENCY", "EUR")
    with pytest.raises(RuntimeError, match="must be Ed25519"):
        revolut_merchant.validate_revolut_configuration()


def test_revolut_api_request_sets_signing_headers_when_required(monkeypatch):
    private_key, pem = _new_test_signing_key()
    monkeypatch.setenv("REVOLUT_ENVIRONMENT", "sandbox")
    monkeypatch.setenv("REVOLUT_MERCHANT_API_KEY", "merchant-api-key")
    monkeypatch.setenv("REVOLUT_API_SIGNING_REQUIRED", "true")
    monkeypatch.setenv("REVOLUT_API_SIGNING_PRIVATE_KEY_PEM", pem)
    monkeypatch.setattr(revolut_merchant.time, "time", lambda: int(FIXED_TIMESTAMP) / 1000)

    captured = {}

    class FakeResponse:
        status = 200

        def read(self):
            return b'{"id":"ok"}'

    class FakeConnection:
        def __init__(self, host, timeout):
            captured["host"] = host
            captured["timeout"] = timeout

        def request(self, method, path, *, body, headers):
            captured.update({
                "method": method,
                "path": path,
                "body": body,
                "headers": dict(headers),
            })

        def getresponse(self):
            return FakeResponse()

        def close(self):
            captured["closed"] = True

    monkeypatch.setattr(revolut_merchant.http.client, "HTTPSConnection", FakeConnection)
    result = revolut_merchant._api_request("GET", "/api/1.0/team-members")

    assert result == {"id": "ok"}
    assert captured["host"] == "sandbox-merchant.revolut.com"
    assert captured["headers"]["Authorization"] == "Bearer merchant-api-key"
    assert captured["headers"]["Revolut-Api-Version"] == "2026-10-06"
    assert captured["headers"]["Revolut-Api-Timestamp"] == FIXED_TIMESTAMP
    _verify_test_signature(
        private_key,
        captured["headers"]["Revolut-Api-Signature"],
        FIXED_TIMESTAMP + "GET" + "/api/1.0/team-members",
    )
    assert captured["body"] is None
    assert captured["closed"] is True


def test_revolut_unsigned_api_request_does_not_send_signing_headers(monkeypatch):
    monkeypatch.setenv("REVOLUT_ENVIRONMENT", "sandbox")
    monkeypatch.setenv("REVOLUT_MERCHANT_API_KEY", "merchant-api-key")
    monkeypatch.setenv("REVOLUT_API_SIGNING_REQUIRED", "false")
    monkeypatch.delenv("REVOLUT_API_SIGNING_PRIVATE_KEY_PEM", raising=False)

    captured = {}

    class FakeResponse:
        status = 200

        def read(self):
            return b'{"id":"ok"}'

    class FakeConnection:
        def __init__(self, host, timeout):
            pass

        def request(self, method, path, *, body, headers):
            captured["headers"] = dict(headers)

        def getresponse(self):
            return FakeResponse()

        def close(self):
            return None

    monkeypatch.setattr(revolut_merchant.http.client, "HTTPSConnection", FakeConnection)
    revolut_merchant._api_request("GET", "/api/orders/" + "a" * 36)
    assert "Revolut-Api-Timestamp" not in captured["headers"]
    assert "Revolut-Api-Signature" not in captured["headers"]


def test_revolut_payment_evidence_is_privileged_for_both_writers():
    for record_type in ("revolut.checkout_created", "revolut.payment_confirmed",
                        "revolut.payment_pending_review"):
        assert is_privileged_type(record_type)
        assert igor_is_privileged_type(record_type)
        assert v4_is_privileged_type(record_type)


def test_revolut_api_signature_covers_encoded_query_string():
    private_key, pem = _new_test_signing_key()
    query = "limit=100&from=2026-12-14T00%3A00%3A00.000Z&to=2026-12-16T00%3A00%3A00.000Z"
    signature = revolut_merchant.build_revolut_api_signature(
        FIXED_TIMESTAMP, "GET", "/api/orders", query, None, pem
    )
    _verify_test_signature(
        private_key,
        signature,
        FIXED_TIMESTAMP + "GET" + "/api/orders" + query,
    )


def test_revolut_api_request_signs_and_sends_exact_query_string(monkeypatch):
    private_key, pem = _new_test_signing_key()
    monkeypatch.setenv("REVOLUT_ENVIRONMENT", "sandbox")
    monkeypatch.setenv("REVOLUT_MERCHANT_API_KEY", "merchant-api-key")
    monkeypatch.setenv("REVOLUT_API_SIGNING_REQUIRED", "true")
    monkeypatch.setenv("REVOLUT_API_SIGNING_PRIVATE_KEY_PEM", pem)
    monkeypatch.setattr(revolut_merchant.time, "time", lambda: int(FIXED_TIMESTAMP) / 1000)

    captured = {}

    class FakeResponse:
        status = 200

        def read(self):
            return b'{"orders":[]}'

    class FakeConnection:
        def __init__(self, host, timeout):
            captured["host"] = host

        def request(self, method, path, *, body, headers):
            captured.update({"method": method, "path": path, "headers": dict(headers)})

        def getresponse(self):
            return FakeResponse()

        def close(self):
            return None

    monkeypatch.setattr(revolut_merchant.http.client, "HTTPSConnection", FakeConnection)
    query = "limit=100&from=2026-12-14T00%3A00%3A00.000Z&to=2026-12-16T00%3A00%3A00.000Z"
    response = revolut_merchant._api_request("GET", "/api/orders", query=query)

    assert response == {"orders": []}
    assert captured["path"] == "/api/orders?" + query
    _verify_test_signature(
        private_key,
        captured["headers"]["Revolut-Api-Signature"],
        FIXED_TIMESTAMP + "GET" + "/api/orders" + query,
    )
