#!/usr/bin/env python3
"""Independently verify one invoice.verify result from the tenant Evidence chain.

This verifier is service-specific, not agent-count-specific. It reads all tenant
Evidence records, verifies the complete chain, finds the exact trusted
provenance.runtime result, and independently recomputes invoice arithmetic.
It never prints or accepts raw invoice text.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any, Mapping

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sqlalchemy import select

from app.database import SessionLocal
from app.igor_evidence_verifier import (
    trusted_record,
    verify_chain,
    verify_invoice_business_result,
)
from app.models import EvidenceRecord

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")


def _contains_raw_invoice_text(value: Any) -> bool:
    """Reject evidence/result structures that embed the source invoice text."""
    if isinstance(value, dict):
        return any(
            key == "invoice_text" or _contains_raw_invoice_text(item)
            for key, item in value.items()
        )
    if isinstance(value, (list, tuple)):
        return any(_contains_raw_invoice_text(item) for item in value)
    return False


def verify_invoice_runtime_evidence(
    records: list[dict],
    *,
    tenant_id: str,
    execution_job_id: str,
    run_id: str,
) -> tuple[bool, dict]:
    """Verify all chain records and one exact invoice runtime result."""
    if not isinstance(records, list) or not records:
        return False, {"status": "BLOCK", "reason": "tenant Evidence chain is empty"}
    if not all(isinstance(value, str) and value for value in (tenant_id, execution_job_id, run_id)):
        return False, {"status": "BLOCK", "reason": "tenant, execution job and run identifiers are required"}

    chain_ok, chain_reason = verify_chain(records)
    if not chain_ok:
        return False, {"status": "BLOCK", "reason": chain_reason}

    matches = []
    for row in records:
        if row.get("tenant_id") != tenant_id or row.get("record_type") != "provenance.runtime":
            continue
        try:
            payload = json.loads(row.get("payload_json", ""))
        except (TypeError, ValueError):
            return False, {"status": "BLOCK", "reason": "provenance.runtime payload is invalid"}
        if (
            isinstance(payload, dict)
            and payload.get("run_id") == run_id
            and payload.get("execution_job_id") == execution_job_id
        ):
            matches.append((row, payload))

    if len(matches) != 1:
        return False, {
            "status": "BLOCK",
            "reason": "expected exactly one trusted provenance.runtime record for this run and job",
            "matching_runtime_records": len(matches),
            "tenant_evidence_record_count": len(records),
        }

    row, payload = matches[0]
    if not trusted_record(row):
        return False, {"status": "BLOCK", "reason": "provenance.runtime record is not a trusted runtime record"}
    if (
        payload.get("schema") != "ola.invoice-runtime-result-evidence.v1"
        or payload.get("order_id") in (None, "")
        or payload.get("requester_id") in (None, "")
        or payload.get("service_id") != "invoice.verify"
        or payload.get("service_version") != "1.0.0"
        or payload.get("run_id") != run_id
        or payload.get("execution_job_id") != execution_job_id
        or not _SHA256_RE.fullmatch(payload.get("request_hash") or "")
        or payload.get("task_sha256") != payload.get("request_hash")
        or not _SHA256_RE.fullmatch(payload.get("invoice_text_sha256") or "")
        or not _COMMIT_RE.fullmatch(payload.get("source_commit") or "")
        or payload.get("igor_verification") != {
            "status": "VERIFIED",
            "verifier": "app.igor_evidence_verifier.verify_invoice_business_result",
        }
        or "task" in payload
        or "invoice_text" in payload
        or _contains_raw_invoice_text(payload.get("result"))
    ):
        return False, {"status": "BLOCK", "reason": "provenance.runtime result envelope is incomplete or contains raw invoice text"}

    result = payload.get("result")
    result_sha256 = payload.get("result_sha256")
    model_evidence = payload.get("model_evidence")
    if not isinstance(result, dict) or model_evidence != result.get("model_evidence"):
        return False, {"status": "BLOCK", "reason": "runtime result/model evidence mismatch"}
    if result.get("invoice_text_sha256") != payload.get("invoice_text_sha256"):
        return False, {"status": "BLOCK", "reason": "source-text digest does not match the invoice business result"}

    expected_bindings = {
        "tenant_id": tenant_id,
        "order_id": payload["order_id"],
        "execution_job_id": execution_job_id,
        "requester_id": payload["requester_id"],
        "request_hash": payload["request_hash"],
    }
    igor_ok, igor_reason = verify_invoice_business_result(
        result,
        result_sha256,
        expected_bindings=expected_bindings,
        expected_invoice_text_sha256=payload["invoice_text_sha256"],
    )
    if not igor_ok:
        return False, {
            "status": "BLOCK",
            "reason": f"independent IGOR invoice verification failed: {igor_reason}",
            "runtime_evidence_id": row["id"],
        }

    return True, {
        "status": "VERIFIED",
        "tenant_id": tenant_id,
        "order_id": payload["order_id"],
        "execution_job_id": execution_job_id,
        "run_id": run_id,
        "runtime_evidence_id": row["id"],
        "runtime_evidence_seq": row["seq"],
        "runtime_evidence_record_hash": row["record_hash"],
        "business_result_sha256": result_sha256,
        "invoice_text_sha256": payload["invoice_text_sha256"],
        "service_id": payload["service_id"],
        "service_version": payload["service_version"],
        "verification_status": result.get("verification_status"),
        "recommendation": result.get("recommendation"),
        "payment_action": result.get("payment_action"),
        "real_llm_invoked": model_evidence.get("real_llm_invoked") is True,
        "provider": model_evidence.get("provider"),
        "model": model_evidence.get("model"),
        "model_response_sha256": model_evidence.get("response_sha256"),
        "independent_igor": "VERIFIED",
        "tenant_evidence_record_count": len(records),
        "raw_invoice_text_emitted": False,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tenant-id", required=True)
    parser.add_argument("--execution-job-id", required=True)
    parser.add_argument("--run-id", required=True)
    args = parser.parse_args()

    try:
        with SessionLocal() as db:
            rows = db.scalars(
                select(EvidenceRecord)
                .where(EvidenceRecord.tenant_id == args.tenant_id)
                .order_by(EvidenceRecord.seq.asc())
            ).all()
            records = [{
                "id": row.id,
                "tenant_id": row.tenant_id,
                "seq": row.seq,
                "record_type": row.record_type,
                "payload_json": row.payload_json,
                "prev_hash": row.prev_hash,
                "record_hash": row.record_hash,
            } for row in rows]
        ok, report = verify_invoice_runtime_evidence(
            records,
            tenant_id=args.tenant_id,
            execution_job_id=args.execution_job_id,
            run_id=args.run_id,
        )
    except Exception as exc:
        ok = False
        report = {"status": "BLOCK", "reason": f"verifier failed closed: {type(exc).__name__}"}

    stream = sys.stdout if ok else sys.stderr
    print(json.dumps(report, sort_keys=True, ensure_ascii=False), file=stream)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
