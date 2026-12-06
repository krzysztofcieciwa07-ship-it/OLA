import hashlib
import json
import uuid

from app.api_key_hashing import api_key_fingerprint
from app.database import SessionLocal, append_evidence_atomic
from app.models import ApiKey, Tenant
from app.nina_capability_verifier import verify_nina_capability_run


def _seed_chain(*, include_completion=True, capability="safe_expression"):
    tenant_id = str(uuid.uuid4())
    api_key = f"nina-verifier-{uuid.uuid4().hex}"
    run_id = str(uuid.uuid4())
    task = "Calculate 17 * 23"
    task_digest = hashlib.sha256(task.encode("utf-8")).hexdigest()
    source_commit = "a" * 40
    tools = ["safe_expression"]
    tools_digest = hashlib.sha256(
        json.dumps(tools, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    identity = {
        "tenant_id": tenant_id, "run_id": run_id, "task_id": "task-1",
        "task_digest": task_digest, "requested_tools": tools,
        "requested_tools_digest": tools_digest, "source_commit": source_commit,
    }
    effect_id = str(uuid.uuid4())
    with SessionLocal() as db:
        db.add(Tenant(id=tenant_id, name="nina-verifier"))
        db.add(ApiKey(id=str(uuid.uuid4()), tenant_id=tenant_id,
                      key_hash=api_key_fingerprint(api_key)))
        db.commit()

    def save(record_type, extra):
        append_evidence_atomic(tenant_id, record_type, {
            "event": record_type, **identity, **extra,
        })

    save("execution.nina.run.start", {"status": "STARTED"})
    save("execution.nina.capability.started", {
        "capability": capability, "effect_id": effect_id, "ordinal": 0,
        "input_digest": "b" * 64,
    })
    completed = False
    if include_completion:
        save("execution.nina.capability.completed", {
            "capability": capability, "effect_id": effect_id, "ordinal": 0,
            "output_digest": "c" * 64, "invocation_type": "capability_only",
        })
        completed = True
    save("execution.nina.run.end", {
        "status": "COMPLETED" if completed else "FINALIZATION_PENDING",
        "started_count": 1, "completed_count": 1 if completed else 0,
        "failed_count": 0, "effect_ids": [effect_id],
    })

    with SessionLocal() as db:
        rows = db.query(__import__("app.models", fromlist=["EvidenceRecord"]).EvidenceRecord).filter_by(
            tenant_id=tenant_id
        ).order_by(__import__("app.models", fromlist=["EvidenceRecord"]).EvidenceRecord.seq.asc()).all()
    records = [{
        "id": row.id, "tenant_id": row.tenant_id, "seq": row.seq,
        "prev_hash": row.prev_hash, "record_hash": row.record_hash,
        "record_type": row.record_type, "payload_json": row.payload_json,
    } for row in rows]
    return records, tenant_id, run_id, source_commit, task_digest, tools


def test_verifier_accepts_exact_complete_capability_lifecycle():
    records, tenant_id, run_id, commit, task_digest, tools = _seed_chain()
    result = verify_nina_capability_run(
        records, tenant_id=tenant_id, run_id=run_id,
        expected_commit=commit, expected_task_digest=task_digest,
        expected_tools=tools,
    )
    assert result["status"] == "VERIFIED", result
    assert result["event_count"] == 4
    assert result["requested_tools"] == tools


def test_verifier_blocks_missing_completion_even_with_terminal_record():
    records, tenant_id, run_id, commit, task_digest, tools = _seed_chain(
        include_completion=False,
    )
    result = verify_nina_capability_run(
        records, tenant_id=tenant_id, run_id=run_id,
        expected_commit=commit, expected_task_digest=task_digest,
        expected_tools=tools,
    )
    assert result["status"] == "BLOCK"
    assert "sequence" in result["reason"]


def test_verifier_blocks_unrequested_capability():
    records, tenant_id, run_id, commit, task_digest, tools = _seed_chain(
        capability="llm_agent",
    )
    result = verify_nina_capability_run(
        records, tenant_id=tenant_id, run_id=run_id,
        expected_commit=commit, expected_task_digest=task_digest,
        expected_tools=tools,
    )
    assert result["status"] == "BLOCK"
    assert "binding" in result["reason"]
