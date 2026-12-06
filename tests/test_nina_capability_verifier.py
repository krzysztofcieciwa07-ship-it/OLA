import hashlib
import json
import uuid

from app.api_key_hashing import api_key_fingerprint
from app.database import SessionLocal, append_evidence_atomic
from app.models import ApiKey, EvidenceRecord, Tenant
from sqlalchemy import select
from app.nina_capability_verifier import verify_nina_capability_run


def _seed_chain(
    *,
    tools=None,
    include_completion=True,
    duplicate_effect_ids=False,
    llm_response_id="response-1",
):
    tools = list(tools or ["safe_expression"])
    tenant_id = str(uuid.uuid4())
    api_key = f"nina-verifier-{uuid.uuid4().hex}"
    run_id = str(uuid.uuid4())
    task = "Calculate 17 * 23"
    task_digest = hashlib.sha256(task.encode("utf-8")).hexdigest()
    source_commit = "a" * 40
    tools_digest = hashlib.sha256(
        json.dumps(
            tools, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()
    identity = {
        "tenant_id": tenant_id,
        "run_id": run_id,
        "task_id": "task-1",
        "task_digest": task_digest,
        "requested_tools": tools,
        "requested_tools_digest": tools_digest,
        "source_commit": source_commit,
    }
    effect_ids = []
    with SessionLocal() as db:
        db.add(Tenant(id=tenant_id, name="nina-verifier"))
        db.add(ApiKey(
            id=str(uuid.uuid4()), tenant_id=tenant_id,
            key_hash=api_key_fingerprint(api_key),
        ))
        db.commit()

    def save(record_type, extra):
        return append_evidence_atomic(
            tenant_id, record_type, {"event": record_type, **identity, **extra},
        )

    save("execution.nina.run.start", {"status": "STARTED"})
    completed_count = 0
    failed_count = 0
    for ordinal, capability in enumerate(tools):
        effect_id = (
            effect_ids[0]
            if duplicate_effect_ids and effect_ids
            else str(uuid.uuid4())
        )
        effect_ids.append(effect_id)
        save("execution.nina.capability.started", {
            "capability": capability,
            "effect_id": effect_id,
            "ordinal": ordinal,
            "input_digest": "b" * 64,
        })
        if not include_completion:
            continue
        completion = {
            "capability": capability,
            "effect_id": effect_id,
            "ordinal": ordinal,
            "output_digest": "c" * 64,
            "invocation_type": "capability_only",
        }
        if capability == "llm_agent":
            completion.update({
                "invocation_type": "real_llm",
                "provider": "ollama",
                "model": "qwen-test",
                "response_id": llm_response_id,
                "prompt_digest": "d" * 64,
            })
        save("execution.nina.capability.completed", completion)
        completed_count += 1

    save("execution.nina.run.end", {
        "status": "COMPLETED" if completed_count == len(tools) else "FINALIZATION_PENDING",
        "started_count": len(tools),
        "completed_count": completed_count,
        "failed_count": failed_count,
        "effect_ids": effect_ids,
    })

    with SessionLocal() as db:
        rows = db.scalars(
            select(EvidenceRecord)
            .where(EvidenceRecord.tenant_id == tenant_id)
            .order_by(EvidenceRecord.seq.asc())
        ).all()
    records = [{
        "id": row.id,
        "tenant_id": row.tenant_id,
        "seq": row.seq,
        "prev_hash": row.prev_hash,
        "record_hash": row.record_hash,
        "record_type": row.record_type,
        "payload_json": row.payload_json,
    } for row in rows]
    return records, tenant_id, run_id, source_commit, task_digest, tools


def _verify(records, tenant_id, run_id, commit, task_digest, tools):
    return verify_nina_capability_run(
        records,
        tenant_id=tenant_id,
        run_id=run_id,
        expected_commit=commit,
        expected_task_digest=task_digest,
        expected_tools=tools,
    )


def test_verifier_accepts_exact_complete_capability_lifecycle():
    records, tenant_id, run_id, commit, task_digest, tools = _seed_chain()
    result = _verify(records, tenant_id, run_id, commit, task_digest, tools)
    assert result["status"] == "VERIFIED", result
    assert result["event_count"] == 4
    assert result["requested_tools"] == tools


def test_verifier_blocks_missing_completion_even_with_terminal_record():
    records, tenant_id, run_id, commit, task_digest, tools = _seed_chain(
        include_completion=False,
    )
    result = _verify(records, tenant_id, run_id, commit, task_digest, tools)
    assert result["status"] == "BLOCK"
    assert "sequence" in result["reason"]


def test_verifier_blocks_unrequested_capability():
    records, tenant_id, run_id, commit, task_digest, tools = _seed_chain(
        tools=["safe_expression"],
        duplicate_effect_ids=False,
    )
    # Requiring llm_agent while the signed run only requested safe_expression
    # must fail the exact requested-tools/source binding.
    result = _verify(
        records, tenant_id, run_id, commit, task_digest, ["llm_agent"],
    )
    assert result["status"] == "BLOCK"
    assert "binding" in result["reason"]


def test_verifier_blocks_capability_outside_registered_set():
    records, tenant_id, run_id, commit, task_digest, tools = _seed_chain(
        tools=["shell"],
    )
    result = _verify(records, tenant_id, run_id, commit, task_digest, tools)
    assert result["status"] == "BLOCK"
    assert "registered" in result["reason"]


def test_verifier_blocks_duplicate_effect_id_even_when_chain_is_valid():
    tools = ["safe_expression", "local_mcp_tool_registry.sha256"]
    records, tenant_id, run_id, commit, task_digest, tools = _seed_chain(
        tools=tools, duplicate_effect_ids=True,
    )
    result = _verify(records, tenant_id, run_id, commit, task_digest, tools)
    assert result["status"] == "BLOCK"
    assert "pairing" in result["reason"] or "uniqueness" in result["reason"]


def test_verifier_rejects_tenant_substitution():
    records, tenant_id, run_id, commit, task_digest, tools = _seed_chain()
    result = _verify(records, "other-tenant", run_id, commit, task_digest, tools)
    assert result["status"] == "BLOCK"
    assert "tenant" in result["reason"]


def test_verifier_rejects_wrong_source_commit():
    records, tenant_id, run_id, commit, task_digest, tools = _seed_chain()
    result = _verify(records, tenant_id, run_id, "b" * 40, task_digest, tools)
    assert result["status"] == "BLOCK"
    assert "binding" in result["reason"]


def test_verifier_rejects_wrong_task_digest():
    records, tenant_id, run_id, commit, task_digest, tools = _seed_chain()
    result = _verify(records, tenant_id, run_id, commit, "e" * 64, tools)
    assert result["status"] == "BLOCK"
    assert "binding" in result["reason"]


def test_verifier_accepts_real_llm_only_with_response_provenance():
    records, tenant_id, run_id, commit, task_digest, tools = _seed_chain(
        tools=["llm_agent"], llm_response_id="response-llm-1",
    )
    result = _verify(records, tenant_id, run_id, commit, task_digest, tools)
    assert result["status"] == "VERIFIED", result
    assert result["response_ids"] == ["response-llm-1"]


def test_verifier_blocks_llm_without_response_id():
    records, tenant_id, run_id, commit, task_digest, tools = _seed_chain(
        tools=["llm_agent"], llm_response_id=None,
    )
    result = _verify(records, tenant_id, run_id, commit, task_digest, tools)
    assert result["status"] == "BLOCK"
    assert "provenance" in result["reason"]


def test_verifier_is_read_only():
    records, tenant_id, run_id, commit, task_digest, tools = _seed_chain()
    before = json.dumps(records, sort_keys=True)
    result = _verify(records, tenant_id, run_id, commit, task_digest, tools)
    after = json.dumps(records, sort_keys=True)
    assert result["status"] == "VERIFIED"
    assert before == after
