import pytest
from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.approval_signer import (
    ApprovalSignerUnavailable,
    AwsKmsEd25519ApprovalSigner,
    KMS_KEY_SPEC,
    KMS_KEY_USAGE,
    KMS_SIGNING_ALGORITHM,
)

KEY_ARN = "arn:aws:kms:eu-west-1:123456789012:key/12345678-1234-4234-8234-123456789012"
KEY_ID = "ola-approval-kms-v1"


class FakeKms:
    def __init__(
        self,
        *,
        key_spec=KMS_KEY_SPEC,
        key_usage=KMS_KEY_USAGE,
        algorithm=KMS_SIGNING_ALGORITHM,
        key_arn=KEY_ARN,
    ):
        self.private = Ed25519PrivateKey.generate()
        self.key_spec = key_spec
        self.key_usage = key_usage
        self.algorithm = algorithm
        self.key_arn = key_arn
        self.sign_calls = []
        self.public_bytes = self.private.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    def get_public_key(self, *, KeyId):
        return {
            "KeyId": self.key_arn,
            "KeySpec": self.key_spec,
            "KeyUsage": self.key_usage,
            "SigningAlgorithms": [self.algorithm],
            "PublicKey": self.public_bytes,
        }

    def sign(self, **kwargs):
        self.sign_calls.append(kwargs)
        return {
            "KeyId": self.key_arn,
            "SigningAlgorithm": self.algorithm,
            "Signature": self.private.sign(kwargs["Message"]),
        }


@pytest.fixture
def payload():
    return {
        "schema": "ola.signed-approval/v1",
        "operation": "paid-order",
        "order_id": "00000000-0000-4000-8000-000000000001",
    }


def test_signs_and_verifies_with_pinned_kms_public_key(payload):
    kms = FakeKms()
    signer = AwsKmsEd25519ApprovalSigner(client=kms, key_arn=KEY_ARN, key_id=KEY_ID)
    envelope = signer.sign_payload(payload)
    assert envelope["payload"] == payload
    assert envelope["signature"]["algorithm"] == "Ed25519"
    assert envelope["signature"]["key_id"] == KEY_ID
    assert signer.verify_envelope(envelope) is True
    assert kms.sign_calls[0]["KeyId"] == KEY_ARN
    assert kms.sign_calls[0]["MessageType"] == "RAW"
    assert kms.sign_calls[0]["SigningAlgorithm"] == "ED25519_SHA_512"


def test_payload_tampering_is_rejected(payload):
    signer = AwsKmsEd25519ApprovalSigner(client=FakeKms(), key_arn=KEY_ARN, key_id=KEY_ID)
    envelope = signer.sign_payload(payload)
    envelope["payload"]["order_id"] = "00000000-0000-4000-8000-000000000002"
    assert signer.verify_envelope(envelope) is False


def test_wrong_kms_key_spec_fails_closed():
    signer = AwsKmsEd25519ApprovalSigner(
        client=FakeKms(key_spec="ECC_NIST_P256"),
        key_arn=KEY_ARN,
        key_id=KEY_ID,
    )
    with pytest.raises(ApprovalSignerUnavailable, match="not the pinned Ed25519"):
        signer.trusted_public_key()


def test_wrong_kms_key_usage_fails_closed():
    signer = AwsKmsEd25519ApprovalSigner(
        client=FakeKms(key_usage="ENCRYPT_DECRYPT"),
        key_arn=KEY_ARN,
        key_id=KEY_ID,
    )
    with pytest.raises(ApprovalSignerUnavailable):
        signer.trusted_public_key()


def test_wrong_kms_key_arn_fails_closed():
    signer = AwsKmsEd25519ApprovalSigner(
        client=FakeKms(key_arn="arn:aws:kms:eu-west-1:123456789012:key/87654321-1234-4234-8234-123456789012"),
        key_arn=KEY_ARN,
        key_id=KEY_ID,
    )
    with pytest.raises(ApprovalSignerUnavailable):
        signer.trusted_public_key()


def test_invalid_kms_public_key_fails_closed():
    kms = FakeKms()
    kms.public_bytes = b"not-a-der-public-key"
    signer = AwsKmsEd25519ApprovalSigner(client=kms, key_arn=KEY_ARN, key_id=KEY_ID)
    with pytest.raises(ApprovalSignerUnavailable, match="invalid public key"):
        signer.trusted_public_key()


def test_oversize_payload_is_rejected_before_kms_sign(payload):
    signer = AwsKmsEd25519ApprovalSigner(client=FakeKms(), key_arn=KEY_ARN, key_id=KEY_ID)
    payload["large"] = "x" * 5000
    with pytest.raises(ApprovalSignerUnavailable, match="raw-message limit"):
        signer.sign_payload(payload)


def test_kms_invalid_signature_response_fails_closed(payload):
    class BadKms(FakeKms):
        def sign(self, **kwargs):
            return {
                "KeyId": self.key_arn,
                "SigningAlgorithm": self.algorithm,
                "Signature": b"bad",
            }

    signer = AwsKmsEd25519ApprovalSigner(client=BadKms(), key_arn=KEY_ARN, key_id=KEY_ID)
    with pytest.raises(ApprovalSignerUnavailable, match="invalid Ed25519 signature"):
        signer.sign_payload(payload)


def test_missing_environment_configuration_fails_closed():
    with pytest.raises(ApprovalSignerUnavailable, match="configuration is incomplete"):
        AwsKmsEd25519ApprovalSigner.from_environment(environ={})


def test_invalid_key_arn_and_key_id_fail_closed():
    with pytest.raises(ApprovalSignerUnavailable):
        AwsKmsEd25519ApprovalSigner(client=FakeKms(), key_arn="alias/ola", key_id=KEY_ID)
    with pytest.raises(ApprovalSignerUnavailable):
        AwsKmsEd25519ApprovalSigner(client=FakeKms(), key_arn=KEY_ARN, key_id="bad key")


def test_wrong_signing_algorithm_fails_closed():
    signer = AwsKmsEd25519ApprovalSigner(
        client=FakeKms(algorithm="ECDSA_SHA_256"),
        key_arn=KEY_ARN,
        key_id=KEY_ID,
    )
    with pytest.raises(ApprovalSignerUnavailable):
        signer.trusted_public_key()


def test_kms_client_error_fails_closed():
    class DeniedKms(FakeKms):
        def get_public_key(self, *, KeyId):
            raise ClientError(
                {"Error": {"Code": "AccessDeniedException", "Message": "denied"}},
                "GetPublicKey",
            )

    signer = AwsKmsEd25519ApprovalSigner(client=DeniedKms(), key_arn=KEY_ARN, key_id=KEY_ID)
    with pytest.raises(ApprovalSignerUnavailable, match="public-key lookup failed"):
        signer.trusted_public_key()


def test_invalid_envelope_shape_returns_false():
    signer = AwsKmsEd25519ApprovalSigner(client=FakeKms(), key_arn=KEY_ARN, key_id=KEY_ID)
    assert signer.verify_envelope({"not": "an envelope"}) is False


def test_environment_factory_accepts_explicit_region_and_injected_kms_client():
    signer = AwsKmsEd25519ApprovalSigner.from_environment(
        environ={
            "OLA_APPROVAL_KMS_KEY_ARN": KEY_ARN,
            "OLA_APPROVAL_KMS_KEY_ID": KEY_ID,
            "OLA_APPROVAL_KMS_REGION": "eu-west-1",
        },
        client=FakeKms(),
    )
    assert signer.trusted_public_key().key_id == KEY_ID
