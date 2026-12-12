import hashlib
import json

from .igor_evidence_verifier import verify_chain, trusted_record
from .agent_worker_attestation import verify_worker_attestation


def build_replay(records):
    replay = []
    for record in sorted(records, key=lambda item: item["seq"]):
        try:
            payload = json.loads(record["payload_json"])
        except (TypeError, json.JSONDecodeError):
            payload = None
        if isinstance(payload, dict):
            replay.append({
                "id": record.get("id"),
                "tenant_id": record.get("tenant_id"),
                "seq": record["seq"],
                "record_type": record.get("record_type"),
                "run_id": payload.get("run_id"),
                "input_digest": payload.get("input_digest"),
                "tool": payload.get("tool"),
                "status": payload.get("status"),
            })
        else:
            replay.append({
                "id": record.get("id"),
                "tenant_id": record.get("tenant_id"),
                "seq": record.get("seq"),
                "record_type": record.get("record_type"),
                "run_id": None,
                "input_digest": None,
                "tool": None,
                "status": None,
            })
    return replay


def verify_replay(records, expected_run_id, expected_tenant_id,
                  expected_record_count=None, expected_tip_hash=None):
    if not records:
        return {"status": "UNKNOWN", "reason": "replay is empty", "event_count": 0}

    if expected_record_count is not None and len(records) != expected_record_count:
        return {"status": "BLOCK", "reason": "record count mismatch", "event_count": len(records),
                "expected_record_count": expected_record_count}

    for record in records:
        if not isinstance(record, dict):
            return {"status": "BLOCK", "reason": "record must be a dict", "event_count": len(records)}
        required = {"tenant_id", "seq", "prev_hash", "record_hash", "record_type", "payload_json"}
        if not required.issubset(record):
            return {"status": "BLOCK", "reason": "evidence record is incomplete", "event_count": len(records)}
        if record.get("tenant_id") != expected_tenant_id:
            return {"status": "BLOCK", "reason": "tenant provenance mismatch", "event_count": len(records)}
        if not isinstance(record.get("record_type"), str) or not record["record_type"]:
            return {"status": "BLOCK", "reason": "record type is missing", "event_count": len(records)}
        if not isinstance(record.get("payload_json"), str):
            return {"status": "BLOCK", "reason": "missing payload_json", "event_count": len(records)}
        try:
            payload = json.loads(record["payload_json"])
        except json.JSONDecodeError:
            return {"status": "BLOCK", "reason": "invalid payload_json", "event_count": len(records)}
        if not isinstance(payload, dict):
            return {"status": "BLOCK", "reason": "payload must be a dict", "event_count": len(records)}

    chain_ok, reason = verify_chain(records)
    if not chain_ok:
        return {"status": "BLOCK", "reason": reason, "event_count": len(records)}

    if expected_tip_hash is not None and records[-1].get("record_hash") != expected_tip_hash:
        return {"status": "BLOCK", "reason": "tip hash mismatch", "event_count": len(records),
                "tip_hash": records[-1].get("record_hash")}

    run_starts = [
        json.loads(record["payload_json"])
        for record in records
        if record.get("record_type") == "execution.run.start"
        and json.loads(record["payload_json"]).get("run_id") == expected_run_id
    ]
    if len(run_starts) > 1:
        return {"status": "BLOCK", "reason": "duplicate run-start records",
                "event_count": len(records)}
    # Older replay-only records did not always include lifecycle start events.
    # Preserve that legacy path as in-process only; isolated-worker evidence
    # requires a matching explicit start record and cannot use this fallback.
    has_run_start = len(run_starts) == 1
    execution_boundary = (
        run_starts[0].get("execution_boundary", "in_process")
        if has_run_start else "in_process"
    )
    if execution_boundary not in {"in_process", "isolated_worker_container_v1"}:
        return {"status": "BLOCK", "reason": "unknown agent execution boundary",
                "event_count": len(records)}

    run_record_count = 0
    worker_instance_ids = set()
    isolated_agent_roles = []
    prior_execution_for_verification = []
    for record in records:
        payload = json.loads(record["payload_json"])
        if payload.get("run_id") == expected_run_id and record.get("record_type", "").startswith("agent."):
            if not trusted_record(record):
                return {"status": "BLOCK", "reason": "legacy or untrusted agent evidence", "event_count": len(records)}
            expected_type = f"agent.{payload.get('agent', '')}"
            if payload.get("agent") is None or record["record_type"] != expected_type:
                return {"status": "BLOCK", "reason": "run record type mismatch", "event_count": len(records)}
            if payload.get("status") != "RECORDED":
                return {"status": "BLOCK", "reason": "producer record must be RECORDED, not self-verified", "event_count": len(records)}
            if (payload.get("execution_boundary", "in_process") != execution_boundary
                    or (execution_boundary == "isolated_worker_container_v1" and not has_run_start)):
                return {"status": "BLOCK", "reason": "unexpected agent execution boundary", "event_count": len(records)}
            if execution_boundary == "isolated_worker_container_v1":
                try:
                    import uuid
                    uuid.UUID(payload.get("worker_request_id", ""))
                except (ValueError, TypeError, AttributeError):
                    return {"status": "BLOCK", "reason": "isolated worker request identity is invalid", "event_count": len(records)}
                response_digest = payload.get("worker_response_digest")
                if (payload.get("worker_protocol") != "ola.agent-worker.v1"
                        or payload.get("worker_profile") != "ola-agent-worker-unprivileged-v1"
                        or not isinstance(response_digest, str) or len(response_digest) != 64
                        or any(character not in "0123456789abcdef" for character in response_digest)):
                    return {"status": "BLOCK", "reason": "isolated worker provenance is incomplete", "event_count": len(records)}
                prior_execution = [
                    {
                        "agent": prior.get("agent"),
                        "capability": prior.get("capability"),
                        "tool_output": prior.get("tool_output"),
                    }
                    for prior in prior_execution_for_verification
                ]
                expected_prior_execution_digest = hashlib.sha256(
                    json.dumps(
                        prior_execution, sort_keys=True, separators=(",", ":"),
                        ensure_ascii=False,
                    ).encode("utf-8")
                ).hexdigest()
                attestation_ok, attestation_reason = verify_worker_attestation(
                    payload,
                    payload.get("agent"),
                    expected_prior_execution_digest=expected_prior_execution_digest,
                )
                if not attestation_ok:
                    return {"status": "BLOCK", "reason": attestation_reason,
                            "event_count": len(records)}
                worker_instance_ids.add(payload.get("worker_instance_id"))
                isolated_agent_roles.append(payload.get("agent"))
                prior_execution_for_verification.append(payload)
            if (payload.get("model_output_role") != "advisory_only"
                    or payload.get("action_result_source") != "registered_capability"):
                return {"status": "BLOCK", "reason": "ambiguous model/action provenance", "event_count": len(records)}
            run_record_count += 1

    if run_record_count == 0:
        return {"status": "BLOCK", "reason": "run provenance mismatch", "event_count": len(records)}
    if (execution_boundary == "isolated_worker_container_v1"
            and (not has_run_start or len(worker_instance_ids) != 1
                 or run_record_count != 6
                 or tuple(isolated_agent_roles) != (
                     "codeact", "react", "agentic_rag",
                     "mcp_tool_use", "self_reflection", "multi_agent",
                 ))):
        return {"status": "BLOCK", "reason": "isolated agent run does not bind all six roles to one worker instance",
                "event_count": len(records)}

    return {
        "status": "VERIFIED",
        "reason": "raw evidence records, producer status, execution boundary, worker provenance where applicable, and hash chain verified",
        "verification_scope": [
            "raw_record_structure",
            "producer_status_is_recorded",
            "execution_boundary_matches_run_start" if has_run_start else "legacy_replay_without_run_start",
            "worker_response_hmac_body_prior_execution_context_and_capability_binding" if execution_boundary == "isolated_worker_container_v1" else "legacy_in_process_boundary",
            "single_worker_process_instance_across_all_roles" if execution_boundary == "isolated_worker_container_v1" else "no_worker_instance_binding_for_legacy_run",
            "model_and_action_result_sources_are_distinguished",
            "tenant_hash_chain_integrity",
        ],
        "not_established": [
            "worker_compromise_resistance_between_roles" if execution_boundary == "isolated_worker_container_v1" else "isolated_or_independent_agent_processes",
            "semantic_correctness_of_registered_capabilities",
            "model_generated_action_results",
        ],
        "event_count": len(records),
        "run_event_count": run_record_count,
        "run_id": expected_run_id,
        "tenant_id": expected_tenant_id,
        "worker_instance_id": (
            next(iter(worker_instance_ids)) if worker_instance_ids else None
        ),
        "worker_instance_count": len(worker_instance_ids),
        "first_seq": 0,
        "last_seq": records[-1]["seq"],
        "tip_hash": records[-1]["record_hash"],
    }
