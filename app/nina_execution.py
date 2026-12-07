"""Shared NINA capability execution service for public and paid-order entry points."""
import json

from sqlalchemy import select

from .database import SessionLocal, append_evidence_atomic
from .models import EvidenceRecord
from .nina import NinaOrchestrator, NinaTask
from .runtime_provenance import runtime_source_commit
from .igor import IgorVerifier
from .replay import build_replay
from .nina_capability_verifier import verify_nina_capability_run
from .human_gate import ReviewDecision
from .nina_igor import NinaIgorChain
from .decision_report import build_decision_report


def append_record(tenant_id, record_type, payload, *, deduplicate=False):
    return append_evidence_atomic(tenant_id, record_type, payload, deduplicate=deduplicate)


def _record_dict(row):
    return {
        "id": row.id,
        "tenant_id": row.tenant_id,
        "seq": row.seq,
        "prev_hash": row.prev_hash,
        "record_hash": row.record_hash,
        "record_type": row.record_type,
        "payload_json": row.payload_json,
    }


def run_nina_task(
    tenant_id, requester_id, task_text, requested_tools, *, execution_context=None,
    dispatcher=None,
):
    if not isinstance(task_text, str) or not task_text.strip():
        raise ValueError("task is required")
    if not isinstance(requested_tools, list):
        raise ValueError("requested_tools must be a list")
    execution_context = dict(execution_context or {})
    nina_task = NinaTask.create(tenant_id, task_text, requested_tools)
    nina = NinaOrchestrator()
    plan = nina.plan(nina_task)
    if plan.status != "ALLOW":
        return {
            "task_id": nina_task.task_id,
            "nina": {"status": plan.status, "reason": plan.reason},
            "igor": {"status": "UNKNOWN", "reason": "execution did not start"},
            "provenance": {"status": "NOT_CREATED"},
            "replay": [],
            "replay_verification": {"status": "UNKNOWN", "reason": "execution did not start"},
            "human_gate": {"status": "BLOCK", "reason": "NINA blocked execution"},
            "status": "BLOCK",
        }

    if dispatcher is None:
        from .execution_policy_runtime import AGENT_RUN_DISPATCHER
        dispatcher = AGENT_RUN_DISPATCHER

    execution_result = nina.execute(
        nina_task, dispatcher=dispatcher, append=append_record,
    )
    runtime = execution_result["runtime"]
    run_id = runtime.get("run_id")
    runtime_commit = runtime.get("source_commit") or runtime_source_commit()
    execution = runtime.get("execution", [])
    llm_events = [
        item for item in execution
        if isinstance(item, dict) and item.get("invocation_type") == "real_llm"
    ]
    providers = {item.get("provider") for item in llm_events}
    models = {item.get("model") for item in llm_events}
    provider = next(iter(providers)) if len(providers) == 1 else None
    model = next(iter(models)) if len(models) == 1 else None
    invocation_type = "real_llm" if llm_events else "capability_only"
    response_ids = [item.get("response_id") for item in llm_events]

    if not run_id:
        return {
            "task_id": nina_task.task_id,
            "nina": {"status": "BLOCK", "reason": runtime.get("reason", "run did not start")},
            "igor": {"status": "UNKNOWN", "reason": "no durable run lifecycle"},
            "provenance": {"status": "NOT_CREATED", "commit": runtime_commit or "UNKNOWN"},
            "replay": [],
            "replay_verification": {"status": "UNKNOWN", "reason": "run did not start"},
            "human_gate": {"status": "BLOCK", "reason": "NINA execution did not start"},
            "status": "BLOCK",
        }

    final_result = runtime.get("final_result")
    task_digest = runtime.get("task_digest")
    append_record(
        tenant_id,
        "provenance.runtime",
        {
            "run_id": run_id,
            "task_id": nina_task.task_id,
            "commit": runtime_commit or "UNKNOWN",
            "task": task_text,
            "task_digest": task_digest,
            "result": final_result,
            "provider": provider,
            "model": model,
            "invocation_type": invocation_type,
            "llm_invocations": len(llm_events),
            "response_ids": response_ids,
            "capabilities": list(nina_task.requested_tools),
            "requester_id": requester_id,
            **execution_context,
        },
    )

    with SessionLocal() as db:
        rows = db.scalars(
            select(EvidenceRecord)
            .where(EvidenceRecord.tenant_id == tenant_id)
            .order_by(EvidenceRecord.seq.asc())
        ).all()
    record_dicts = [_record_dict(row) for row in rows]
    run_record_dicts = []
    for record in record_dicts:
        try:
            payload = json.loads(record["payload_json"])
        except (TypeError, ValueError):
            continue
        if isinstance(payload, dict) and payload.get("run_id") == run_id:
            run_record_dicts.append(record)

    lifecycle_verification = verify_nina_capability_run(
        record_dicts,
        tenant_id=tenant_id,
        run_id=run_id,
        expected_commit=runtime_commit,
        expected_task_digest=task_digest,
        expected_tools=nina_task.requested_tools,
    )
    expected_provider = provider if invocation_type == "real_llm" else None
    expected_model = model if invocation_type == "real_llm" else None
    igor = IgorVerifier().verify_records(
        record_dicts,
        runtime_commit,
        task_text,
        final_result,
        expected_provider=expected_provider,
        expected_model=expected_model,
        expected_run_id=run_id,
    )

    runtime_status = (
        "VERIFIED"
        if runtime.get("status") == "COMPLETED"
        and lifecycle_verification.get("status") == "VERIFIED"
        else "BLOCK"
    )
    nina_summary = {
        "status": runtime_status,
        "decision": plan.reason,
        "provider": provider,
        "model": model,
        "invocation_type": invocation_type,
        "llm_invocations": len(llm_events),
        "capability_verification": lifecycle_verification,
    }
    igor_summary = {"status": igor.status, "reason": igor.reason, "checks": igor.checks}
    provenance_status = (
        "VERIFIED"
        if runtime_status == "VERIFIED" and runtime_commit
        and (not llm_events or len(response_ids) == len(llm_events))
        else "BLOCK"
    )
    provenance = {
        "status": provenance_status,
        "commit": runtime_commit or "UNKNOWN",
        "provider": provider,
        "model": model,
        "invocation_type": invocation_type,
        "llm_invocations": len(llm_events),
        "response_ids": response_ids,
        "capabilities": list(nina_task.requested_tools),
    }

    replay = build_replay(record_dicts)
    replay_verification = lifecycle_verification
    review = ReviewDecision(
        False,
        "pending-human-approval",
        "human approval required before promotion",
    )
    terminal = NinaIgorChain.finalize(runtime_status, igor.status, review)
    report = build_decision_report(
        task_id=nina_task.task_id,
        run_id=run_id,
        task=task_text,
        nina=nina_summary,
        igor=igor_summary,
        replay={
            "status": replay_verification["status"],
            "events": replay,
            "verification": replay_verification,
        },
        human_gate=terminal,
        evidence_ids=[record["id"] for record in run_record_dicts],
        human_approved=review.approved,
        human_actor=review.actor,
        human_reason=review.reason,
    )

    replay_integrity_status = (
        "VERIFIED" if replay_verification["status"] == "VERIFIED"
        else replay_verification["status"]
    )
    status_fields = {
        "RUNTIME": nina_summary["status"],
        "EVIDENCE": provenance["status"],
        "REPLAY_INTEGRITY": replay_integrity_status,
        "POLICY": report["policy"]["status"],
        "HUMAN_GATE": "REVIEW",
    }
    execution_allowed_status = NinaIgorChain.derive_status(status_fields)
    status_fields["EXECUTION_ALLOWED"] = execution_allowed_status
    derived_status = execution_allowed_status
    candidate_record = append_record(
        tenant_id,
        "decision.candidate",
        {
            "run_id": run_id,
            "requester_id": requester_id,
            "status_fields": status_fields,
            "candidate_status": derived_status,
            "decision_report_sha256": report["report_sha256"],
            "source_commit": runtime_commit or "UNKNOWN",
            **execution_context,
        },
    )
    tip_hash = candidate_record["record_hash"]

    return {
        "task_id": nina_task.task_id,
        "run_id": run_id,
        "tip_hash": tip_hash,
        "nina": nina_summary,
        "igor": igor_summary,
        "provenance": provenance,
        "replay": replay,
        "replay_verification": replay_verification,
        "human_gate": terminal,
        "policy": report["policy"],
        "status_fields": status_fields,
        "decision_report": report,
        "status": derived_status,
    }
