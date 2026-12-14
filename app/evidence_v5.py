"""Evidence Cryptography V5 primitives; V1-V4 remain historical read-only formats.

V5 adds the immutable database record ID to the authenticated HMAC envelope.
This module does not change the active application writer or perform migrations.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import os
import re
import uuid
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Mapping

DOMAIN = "OLA-EVIDENCE-CHAIN-V5"
VERSION = 5
META_KEY = "__ola_evidence_v5__"
V2_META_KEY = "__ola_evidence_v2__"
V4_META_KEY = "__ola_evidence_v4__"
KEYRING_ENV = "OLA_EVIDENCE_V5_KEYRING_JSON"
ACTIVE_KEY_ENV = "OLA_EVIDENCE_V5_ACTIVE_KEY_ID"
GENESIS_HASH = "0" * 64
MAX_PAYLOAD_BYTES = 1_048_576
MAX_JSON_DEPTH = 32
MAX_KEYRING_ENTRIES = 32
KEY_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
HASH_PATTERN = re.compile(r"^[0-9a-f]{64}$")
TRUSTED_PRODUCER = "ola_runtime"
PUBLIC_PRODUCER = "tenant_api"
PRIVILEGED_PREFIXES = (
    "workflow.", "task.", "human.", "agent.", "provenance.", "decision.",
    "execution.", "verification.", "stripe.", "revenue.", "sales.",
)


class EvidenceV5Error(ValueError):
    """Base class for V5 contract errors."""


class MissingV5KeyError(EvidenceV5Error):
    pass


class UnknownV5KeyError(EvidenceV5Error):
    pass


class InvalidV5KeyringError(EvidenceV5Error):
    pass


class InvalidV5RecordError(EvidenceV5Error):
    pass


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON object key: {key}")
        result[key] = value
    return result


def _check_depth(value: Any, depth: int = 0) -> None:
    if depth > MAX_JSON_DEPTH:
        raise InvalidV5RecordError("payload nesting limit exceeded")
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise InvalidV5RecordError("payload object keys must be strings")
            _check_depth(item, depth + 1)
    elif isinstance(value, list):
        for item in value:
            _check_depth(item, depth + 1)
    elif isinstance(value, float) and not math.isfinite(value):
        raise InvalidV5RecordError("non-finite JSON number")


def canonical_json_v5(value: Any) -> str:
    _check_depth(value)
    try:
        encoded = json.dumps(
            value, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise InvalidV5RecordError("payload is not canonicalizable JSON") from exc
    if len(encoded.encode("utf-8")) > MAX_PAYLOAD_BYTES:
        raise InvalidV5RecordError("payload size limit exceeded")
    return encoded


@dataclass(frozen=True)
class KeyringV5:
    keys: Mapping[str, bytes] = field(repr=False)
    active_key_id: str

    def __post_init__(self) -> None:
        if not isinstance(self.keys, Mapping) or not self.keys:
            raise InvalidV5KeyringError("empty V5 keyring")
        if len(self.keys) > MAX_KEYRING_ENTRIES:
            raise InvalidV5KeyringError("too many V5 keys")
        copied: dict[str, bytes] = {}
        for key_id, key in self.keys.items():
            if not isinstance(key_id, str) or not KEY_ID_PATTERN.fullmatch(key_id):
                raise InvalidV5KeyringError("invalid V5 key_id")
            if not isinstance(key, bytes) or len(key) < 32:
                raise InvalidV5KeyringError("V5 keys must contain at least 256 bits")
            copied[key_id] = bytes(key)
        if not isinstance(self.active_key_id, str) or self.active_key_id not in copied:
            raise UnknownV5KeyError("active V5 key_id is not present in keyring")
        object.__setattr__(self, "keys", MappingProxyType(copied))


def load_keyring_v5(environ: Mapping[str, str] | None = None) -> KeyringV5:
    env = os.environ if environ is None else environ
    raw = env.get(KEYRING_ENV)
    active = env.get(ACTIVE_KEY_ENV)
    if not raw or not active:
        raise MissingV5KeyError("V5 keyring and active key_id are required")
    try:
        parsed = json.loads(raw, object_pairs_hook=_unique_object)
    except (TypeError, ValueError, RecursionError) as exc:
        raise InvalidV5KeyringError("V5 keyring is invalid JSON or contains duplicate keys") from exc
    if not isinstance(parsed, dict) or not parsed or len(parsed) > MAX_KEYRING_ENTRIES:
        raise InvalidV5KeyringError("V5 keyring must be a non-empty object")
    keys: dict[str, bytes] = {}
    for key_id, encoded in parsed.items():
        if not isinstance(encoded, str):
            raise InvalidV5KeyringError("V5 key material must be base64 text")
        try:
            keys[key_id] = base64.b64decode(encoded, validate=True)
        except (ValueError, TypeError) as exc:
            raise InvalidV5KeyringError("invalid V5 base64 key material") from exc
    return KeyringV5(keys=keys, active_key_id=active)


def _is_privileged(record_type: str) -> bool:
    return record_type.startswith(PRIVILEGED_PREFIXES)


def _validate_record_id(value: Any) -> str:
    if not isinstance(value, str):
        raise InvalidV5RecordError("V5 record id is required")
    try:
        parsed = uuid.UUID(value)
    except (ValueError, TypeError, AttributeError) as exc:
        raise InvalidV5RecordError("V5 record id must be a canonical UUID") from exc
    if str(parsed) != value:
        raise InvalidV5RecordError("V5 record id must be a lowercase canonical UUID")
    return value


def seal_payload_v5(
    record_type: str,
    payload: Mapping[str, Any],
    keyring: KeyringV5,
    *,
    producer: str = TRUSTED_PRODUCER,
) -> str:
    if not isinstance(record_type, str) or not record_type.strip():
        raise InvalidV5RecordError("record_type required")
    if not isinstance(payload, Mapping) or any(
        key in payload for key in (V2_META_KEY, V4_META_KEY, META_KEY)
    ):
        raise InvalidV5RecordError("payload must not contain reserved evidence metadata")
    if producer not in (TRUSTED_PRODUCER, PUBLIC_PRODUCER):
        raise InvalidV5RecordError("unknown V5 producer")
    if _is_privileged(record_type) and producer != TRUSTED_PRODUCER:
        raise InvalidV5RecordError("public producer may not write privileged evidence")
    value = dict(payload)
    value[META_KEY] = {
        "version": VERSION,
        "key_id": keyring.active_key_id,
        "record_type": record_type,
        "producer": producer,
    }
    return canonical_json_v5(value)


def _record_material_v5(record: Mapping[str, Any]) -> tuple[bytes, str]:
    required = ("id", "tenant_id", "seq", "prev_hash", "record_type", "payload_json")
    if any(name not in record for name in required):
        raise InvalidV5RecordError("missing V5 authenticated field")
    record_id = _validate_record_id(record["id"])
    tenant_id = record["tenant_id"]
    if not isinstance(tenant_id, str) or not tenant_id:
        raise InvalidV5RecordError("tenant_id required")
    seq = record["seq"]
    if type(seq) is not int or seq < 0:
        raise InvalidV5RecordError("invalid sequence")
    previous = record["prev_hash"]
    if not isinstance(previous, str) or not HASH_PATTERN.fullmatch(previous):
        raise InvalidV5RecordError("invalid predecessor hash")
    record_type = record["record_type"]
    if not isinstance(record_type, str) or not record_type:
        raise InvalidV5RecordError("record_type required")
    payload_json = record["payload_json"]
    if not isinstance(payload_json, str) or len(payload_json.encode("utf-8")) > MAX_PAYLOAD_BYTES:
        raise InvalidV5RecordError("invalid payload size")
    try:
        payload = json.loads(payload_json, object_pairs_hook=_unique_object)
    except (TypeError, ValueError, RecursionError) as exc:
        raise InvalidV5RecordError("invalid V5 payload_json") from exc
    if not isinstance(payload, dict) or canonical_json_v5(payload) != payload_json:
        raise InvalidV5RecordError("V5 payload_json is not canonical")
    if V2_META_KEY in payload or V4_META_KEY in payload:
        raise InvalidV5RecordError("V5 payload contains legacy version metadata")
    metadata = payload.get(META_KEY)
    if not isinstance(metadata, dict) or set(metadata) != {"version", "key_id", "record_type", "producer"}:
        raise InvalidV5RecordError("V5 metadata is missing or malformed")
    if type(metadata["version"]) is not int or metadata["version"] != VERSION:
        raise InvalidV5RecordError("unsupported evidence version")
    key_id = metadata["key_id"]
    if not isinstance(key_id, str) or not KEY_ID_PATTERN.fullmatch(key_id):
        raise InvalidV5RecordError("invalid V5 key_id")
    if metadata["record_type"] != record_type:
        raise InvalidV5RecordError("V5 record type metadata mismatch")
    producer = metadata["producer"]
    if producer not in (TRUSTED_PRODUCER, PUBLIC_PRODUCER):
        raise InvalidV5RecordError("invalid V5 evidence producer")
    if _is_privileged(record_type) and producer != TRUSTED_PRODUCER:
        raise InvalidV5RecordError("public producer may not write privileged evidence")
    if "producer" in record and record["producer"] != producer:
        raise InvalidV5RecordError("V5 producer metadata mismatch")
    envelope = {
        "domain": DOMAIN,
        "version": VERSION,
        "key_id": key_id,
        "id": record_id,
        "tenant_id": tenant_id,
        "seq": seq,
        "prev_hash": previous,
        "record_type": record_type,
        "producer": producer,
        "payload_json": payload_json,
    }
    material = canonical_json_v5(envelope).encode("utf-8")
    if len(material) > MAX_PAYLOAD_BYTES:
        raise InvalidV5RecordError("V5 authenticated material exceeds size limit")
    return material, key_id


def sign_record_v5(record: Mapping[str, Any], keyring: KeyringV5) -> str:
    material, key_id = _record_material_v5(record)
    if key_id != keyring.active_key_id:
        raise InvalidV5RecordError("new V5 records must use active key_id")
    return hmac.new(keyring.keys[key_id], material, hashlib.sha256).hexdigest()


def verify_record_v5(record: Mapping[str, Any], keyring: KeyringV5) -> bool:
    if not isinstance(record, Mapping):
        raise InvalidV5RecordError("record must be an object")
    material, key_id = _record_material_v5(record)
    key = keyring.keys.get(key_id)
    if key is None:
        raise UnknownV5KeyError("unknown V5 key_id")
    supplied = record.get("record_hash")
    if not isinstance(supplied, str) or not HASH_PATTERN.fullmatch(supplied):
        raise InvalidV5RecordError("invalid record_hash")
    expected = hmac.new(key, material, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, supplied)
