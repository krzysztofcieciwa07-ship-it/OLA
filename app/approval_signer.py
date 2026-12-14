"""AWS KMS-backed Ed25519 signer for OLA Signed Approval Record v1.

The private key remains inside AWS KMS. This adapter does not authorize an
approval, resolve membership, or consume a nonce; callers must complete those
checks before asking it to sign, and must atomically commit the verified
approval/effect in the relevant database transaction.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from typing import Any

from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .approval_contract_v1 import (
    ApprovalContractError,
    signing_input,
    verify_signed_approval_envelope,
)


KMS_KEY_SPEC = "ECC_NIST_EDWARDS25519"
KMS_KEY_USAGE = "SIGN_VERIFY"
KMS_SIGNING_ALGORITHM = "ED25519_SHA_512"
KMS_RAW_MESSAGE_LIMIT = 4096
_KEY_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_KEY_ARN_RE = re.compile(
    r"^arn:(aws|aws-us-gov|aws-cn):kms:[a-z0-9-]+:[0-9]{12}:key/[0-9a-fA-F-]{36}$"
)


class ApprovalSignerUnavailable(RuntimeError):
    """The configured KMS signer is absent, invalid, or unavailable."""


@dataclass(frozen=True)
class TrustedApprovalPublicKey:
    key_id: str
    key_arn: str
    raw_public_key: bytes


class AwsKmsEd25519ApprovalSigner:
    """Sign and verify OLA approval payloads with one pinned AWS KMS key.

    key_id is the stable OLA key identifier stored in approval envelopes;
    key_arn is the exact AWS KMS key ARN. A caller cannot provide or replace
    the trusted public-key mapping through request data.
    """

    def __init__(self, *, client: Any, key_arn: str, key_id: str):
        if not isinstance(key_arn, str) or not _KEY_ARN_RE.fullmatch(key_arn):
            raise ApprovalSignerUnavailable("a full AWS KMS key ARN is required")
        if not isinstance(key_id, str) or not _KEY_ID_RE.fullmatch(key_id):
            raise ApprovalSignerUnavailable("a valid OLA approval key id is required")
        if client is None:
            raise ApprovalSignerUnavailable("AWS KMS client is unavailable")
        self._client = client
        self._key_arn = key_arn
        self._key_id = key_id

    @classmethod
    def from_environment(cls, *, environ=None, client=None):
        env = os.environ if environ is None else environ
        key_arn = env.get("OLA_APPROVAL_KMS_KEY_ARN", "").strip()
        key_id = env.get("OLA_APPROVAL_KMS_KEY_ID", "").strip()
        region = env.get("OLA_APPROVAL_KMS_REGION", "").strip()
        if not region:
            region = env.get("AWS_REGION", "").strip() or env.get("AWS_DEFAULT_REGION", "").strip()
        if not key_arn or not key_id or not region:
            raise ApprovalSignerUnavailable("KMS signer configuration is incomplete")
        if client is None:
            try:
                import boto3
                client = boto3.Session().client(
                    "kms",
                    region_name=region,
                    config=Config(
                        connect_timeout=3,
                        read_timeout=5,
                        retries={"max_attempts": 2, "mode": "standard"},
                    ),
                )
            except Exception:
                raise ApprovalSignerUnavailable("AWS KMS client could not be initialized") from None
        return cls(client=client, key_arn=key_arn, key_id=key_id)

    def trusted_public_key(self) -> TrustedApprovalPublicKey:
        """Load and validate the public half from the pinned KMS key."""
        try:
            result = self._client.get_public_key(KeyId=self._key_arn)
        except (BotoCoreError, ClientError):
            raise ApprovalSignerUnavailable("AWS KMS public-key lookup failed") from None
        except Exception:
            raise ApprovalSignerUnavailable("AWS KMS public-key lookup failed") from None

        if (
            not isinstance(result, dict)
            or result.get("KeyId") != self._key_arn
            or result.get("KeySpec") != KMS_KEY_SPEC
            or result.get("KeyUsage") != KMS_KEY_USAGE
            or KMS_SIGNING_ALGORITHM not in (result.get("SigningAlgorithms") or [])
            or not isinstance(result.get("PublicKey"), (bytes, bytearray))
        ):
            raise ApprovalSignerUnavailable("AWS KMS key is not the pinned Ed25519 signing key")

        try:
            public_key = serialization.load_der_public_key(bytes(result["PublicKey"]))
        except (TypeError, ValueError, UnsupportedAlgorithm):
            raise ApprovalSignerUnavailable("AWS KMS returned an invalid public key") from None
        if not isinstance(public_key, Ed25519PublicKey):
            raise ApprovalSignerUnavailable("AWS KMS public key is not Ed25519")
        raw = public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        if len(raw) != 32:
            raise ApprovalSignerUnavailable("AWS KMS Ed25519 public key has an invalid length")
        return TrustedApprovalPublicKey(self._key_id, self._key_arn, raw)

    def sign_payload(self, payload: dict) -> dict:
        """Return a signed envelope; never expose or export the private key."""
        try:
            message = signing_input(payload)
        except ApprovalContractError as exc:
            raise ApprovalSignerUnavailable(f"approval payload rejected: {exc}") from exc
        if not isinstance(message, bytes) or not message or len(message) > KMS_RAW_MESSAGE_LIMIT:
            raise ApprovalSignerUnavailable("approval payload exceeds the AWS KMS raw-message limit")

        trusted = self.trusted_public_key()
        try:
            result = self._client.sign(
                KeyId=self._key_arn,
                Message=message,
                MessageType="RAW",
                SigningAlgorithm=KMS_SIGNING_ALGORITHM,
            )
        except (BotoCoreError, ClientError):
            raise ApprovalSignerUnavailable("AWS KMS signing operation failed") from None
        except Exception:
            raise ApprovalSignerUnavailable("AWS KMS signing operation failed") from None

        signature = result.get("Signature") if isinstance(result, dict) else None
        if (
            not isinstance(result, dict)
            or result.get("KeyId") != self._key_arn
            or result.get("SigningAlgorithm") != KMS_SIGNING_ALGORITHM
            or not isinstance(signature, (bytes, bytearray))
            or len(signature) != 64
        ):
            raise ApprovalSignerUnavailable("AWS KMS returned an invalid Ed25519 signature")

        import base64
        envelope = {
            "payload": payload,
            "signature": {
                "algorithm": "Ed25519",
                "key_id": trusted.key_id,
                "value": base64.urlsafe_b64encode(bytes(signature)).rstrip(b"=").decode("ascii"),
            },
        }
        try:
            verify_signed_approval_envelope(envelope, {trusted.key_id: trusted.raw_public_key})
        except ApprovalContractError:
            raise ApprovalSignerUnavailable("AWS KMS signature did not verify against its pinned public key") from None
        return envelope

    def verify_envelope(self, envelope: object) -> bool:
        """Verify only against the public key fetched from the configured KMS ARN."""
        trusted = self.trusted_public_key()
        try:
            return verify_signed_approval_envelope(
                envelope,
                {trusted.key_id: trusted.raw_public_key},
            )
        except (ApprovalContractError, KeyError, TypeError, ValueError):
            return False
