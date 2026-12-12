"""V5 append primitive. It is opt-in and does not replace existing runtime writers."""
from __future__ import annotations

import json
import uuid
from typing import Any, Mapping

from sqlalchemy import select

from .evidence_v5 import (
    META_KEY, KeyringV5, canonical_json_v5, load_keyring_v5,
    seal_payload_v5, sign_record_v5,
)
from .igor_evidence_verifier import verify_chain as verify_existing_chain
from .models import EvidenceRecord


def _logical_v5_payload(payload_json: str, *, record_type: str, producer: str) -> str | None:
    try:
        payload = json.loads(payload_json)
    except (TypeError, ValueError, RecursionError):
        return None
    if not isinstance(payload, dict):
        return None
    metadata = payload.get(META_KEY)
    if not isinstance(metadata, dict) or set(metadata) != {"version", "key_id", "record_type", "producer"}:
        return None
    if (
        type(metadata.get("version")) is not int
        or metadata["version"] != 5
        or metadata.get("record_type") != record_type
        or metadata.get("producer") != producer
    ):
        return None
    application_payload = dict(payload)
    del application_payload[META_KEY]
    try:
        return canonical_json_v5(application_payload)
    except ValueError:
        return None


def append_evidence_v5_locked(
    db,
    tenant_id: str,
    record_type: str,
    payload: Mapping[str, Any],
    *,
    producer_id: str = "ola_runtime",
    keyring: KeyringV5 | None = None,
    deduplicate: bool = False,
) -> dict:
    """Append V5 under the caller's existing tenant-chain transaction lock.

    This is deliberately not wired into app.database.append_evidence_atomic yet.
    It supports a reader-first rehearsal against a mixed V1/V2/V3/V4/V5 chain.
    """
    if not isinstance(tenant_id, str) or not tenant_id:
        raise ValueError("tenant_id required for evidence append")
    if not isinstance(record_type, str) or not record_type.strip():
        raise ValueError("record_type required for evidence append")
    if not isinstance(payload, Mapping):
        raise ValueError("evidence payload must be an object")

    ring = keyring or load_keyring_v5()
    logical_payload = canonical_json_v5(dict(payload))
    existing_rows = db.scalars(
        select(EvidenceRecord).where(EvidenceRecord.tenant_id == tenant_id)
        .order_by(EvidenceRecord.seq.asc())
    ).all()
    if existing_rows:
        existing_records = [{
            "id": row.id,
            "tenant_id": row.tenant_id,
            "seq": row.seq,
            "record_type": row.record_type,
            "payload_json": row.payload_json,
            "prev_hash": row.prev_hash,
            "record_hash": row.record_hash,
        } for row in existing_rows]
        chain_ok, chain_reason = verify_existing_chain(existing_records)
        if not chain_ok:
            raise ValueError(f"existing tenant evidence chain is invalid: {chain_reason}")

    if deduplicate:
        candidates = db.scalars(
            select(EvidenceRecord).where(
                EvidenceRecord.tenant_id == tenant_id,
                EvidenceRecord.record_type == record_type,
            ).order_by(EvidenceRecord.seq.asc())
        ).all()
        for existing in candidates:
            candidate_payload = _logical_v5_payload(
                existing.payload_json, record_type=record_type, producer=producer_id,
            )
            if candidate_payload == logical_payload:
                return {
                    "id": existing.id, "tenant_id": tenant_id, "seq": existing.seq,
                    "record_hash": existing.record_hash, "deduplicated": True,
                    "version": 5,
                }

    latest = existing_rows[-1] if existing_rows else None
    seq = latest.seq + 1 if latest is not None else 0
    previous_hash = latest.record_hash if latest is not None else "0" * 64
    payload_json = seal_payload_v5(record_type, payload, ring, producer=producer_id)
    record_id = str(uuid.uuid4())
    material = {
        "id": record_id,
        "tenant_id": tenant_id,
        "seq": seq,
        "prev_hash": previous_hash,
        "record_type": record_type,
        "producer": producer_id,
        "payload_json": payload_json,
    }
    digest = sign_record_v5(material, ring)
    db.add(EvidenceRecord(
        id=record_id,
        tenant_id=tenant_id,
        seq=seq,
        record_type=record_type,
        payload_json=payload_json,
        prev_hash=previous_hash,
        record_hash=digest,
    ))
    db.flush()
    return {
        "id": record_id, "tenant_id": tenant_id, "seq": seq,
        "record_hash": digest, "deduplicated": False, "version": 5,
    }
