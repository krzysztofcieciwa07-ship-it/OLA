import argparse
import hashlib
import json
import os
import sqlite3
import sys
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

ROLES = ["codeact", "react", "agentic_rag", "mcp_tool_use", "self_reflection", "multi_agent"]
EXPECTED_CAPABILITIES = {
    "codeact": "executed_safe_expression",
    "react": "reason_act_observe",
    "agentic_rag": "retrieved_prior_evidence",
    "mcp_tool_use": "invoked_tool",
    "self_reflection": "checked_previous_output",
    "multi_agent": "aggregated_agent_outputs",
}
EXPECTED_INVOCATION = {
    "provider": "local",
    "model": "deterministic-runtime-v1",
    "invocation_type": "local_deterministic_model",
}
from app.agent_worker_attestation import verify_worker_attestation
from app.igor_evidence_verifier import (
    evidence_version,
    trusted_record,
    verify_chain as verify_evidence_chain,
)


def verify_hash_chain(rows):
    records = [{
        "id": row[6],
        "tenant_id": row[0],
        "seq": row[1],
        "record_type": row[2],
        "payload_json": row[3],
        "prev_hash": row[4],
        "record_hash": row[5],
    } for row in rows]
    return verify_evidence_chain(records)


def fail(reason, **extra):
    return {"status": "BLOCK", "reason": reason, **extra}


def verify(tenant_id, run_id, expected_commit, expected_task=None, expected_result=None, db_path=None, expected_provider="local", expected_model="deterministic-runtime-v1", expected_invocation_type="local_deterministic_model"):
    db_path = db_path or os.getenv("OLA_EG_DB_PATH", "/data/ola.db")
    expected_invocation = {
        "provider": expected_provider,
        "model": expected_model,
        "invocation_type": expected_invocation_type,
    }

    if (not isinstance(expected_commit, str) or len(expected_commit) != 40
            or any(character not in "0123456789abcdef" for character in expected_commit)):
        return fail("expected commit must be a full 40-character lowercase SHA-1")
    db = sqlite3.connect(db_path)
    rows = db.execute(
        "SELECT tenant_id, seq, record_type, payload_json, prev_hash, record_hash, id "
        "FROM evidence_records WHERE tenant_id=? ORDER BY seq",
        (tenant_id,),
    ).fetchall()
    db.close()

    # Integrity must be established over the complete evidence store before
    # filtering by run_id; otherwise tampering can hide the corrupted record
    # from the hash-chain check.
    chain_ok, chain_reason = verify_hash_chain(rows)
    if not chain_ok:
        return fail(chain_reason)

    run_rows = []
    run_start_rows = []
    run_end_rows = []
    run_error_rows = []
    for row in rows:
        try:
            payload = json.loads(row[3])
        except (json.JSONDecodeError, TypeError):
            continue
        if payload.get("run_id") != run_id:
            continue
        if row[2].startswith("agent."):
            run_rows.append(row)
        elif row[2] == "execution.run.start":
            run_start_rows.append((row, payload))
        elif row[2] == "execution.run.end":
            run_end_rows.append((row, payload))
        elif row[2] == "execution.run.error":
            run_error_rows.append((row, payload))

    expected_types = [f"agent.{role}" for role in ROLES]
    if [row[2] for row in run_rows] != expected_types:
        return fail("six-agent evidence missing or out of order")
    if len(run_start_rows) != 1 or len(run_end_rows) != 1:
        return fail("complete run lifecycle evidence is required")
    if run_error_rows:
        return fail("run contains a durable execution error record")

    start_row, start_payload = run_start_rows[0]
    end_row, end_payload = run_end_rows[0]
    if not (start_row[1] < run_rows[0][1] and run_rows[-1][1] < end_row[1]):
        return fail("run lifecycle order is invalid")
    if start_payload.get("source_commit") != expected_commit:
        return fail("run-start source commit provenance mismatch")
    if end_payload.get("status") != "COMPLETED":
        return fail("run terminal record is not COMPLETED")
    if end_payload.get("completed_agent_count") != len(ROLES):
        return fail("run terminal agent count mismatch")

    for lifecycle_row in (start_row, end_row):
        lifecycle_record = {
            "id": lifecycle_row[6], "tenant_id": lifecycle_row[0],
            "seq": lifecycle_row[1], "record_type": lifecycle_row[2],
            "payload_json": lifecycle_row[3], "prev_hash": lifecycle_row[4],
            "record_hash": lifecycle_row[5],
        }
        if (evidence_version(lifecycle_record) not in (2, 3, 4, 5)
                or not trusted_record(lifecycle_record)):
            return fail("run lifecycle evidence is not trusted")

    first_payload = json.loads(run_rows[0][3])
    authorization_mode = start_payload.get("authorization_mode", "LEGACY_UNSCOPED")
    if authorization_mode not in ("NINA_ALLOWLIST", "LEGACY_UNSCOPED"):
        return fail("unknown authorization mode in run-start evidence")
    if first_payload.get("authorization_mode", "LEGACY_UNSCOPED") != authorization_mode:
        return fail("run-start authorization mode does not match agent evidence")
    execution_boundary = start_payload.get("execution_boundary", "in_process")
    if execution_boundary not in ("in_process", "isolated_worker_container_v1"):
        return fail("unknown execution boundary in run-start evidence")
    start_task_digest = start_payload.get("task_digest")
    if (not isinstance(start_task_digest, str) or len(start_task_digest) != 64
            or any(character not in "0123456789abcdef" for character in start_task_digest)):
        return fail("run-start task digest is invalid")
    if authorization_mode == "NINA_ALLOWLIST":
        start_authorized = start_payload.get("authorized_capabilities")
        if (not isinstance(start_authorized, list) or not start_authorized
                or any(not isinstance(tool, str) or not tool for tool in start_authorized)
                or len(set(start_authorized)) != len(start_authorized)
                or not set(start_authorized).issubset({
                    "safe_expression", "local_mcp_tool_registry.sha256", "llm_agent"
                })):
            return fail("invalid NINA run-start capability allowlist")
    elif start_payload.get("authorized_capabilities") not in (None, []):
        return fail("legacy unscoped run must not carry a capability allowlist")

    capabilities = {}
    instance_ids = set()
    worker_instance_ids = set()
    context_digests = set()
    invocations = {}
    payloads = []
    for row in run_rows:
        payload = json.loads(row[3])
        payloads.append(payload)
        record = {
            "id": row[6],
            "tenant_id": row[0], "seq": row[1], "record_type": row[2],
            "payload_json": row[3], "prev_hash": row[4], "record_hash": row[5],
        }
        if evidence_version(record) not in (2, 3, 4, 5) or not trusted_record(record):
            return fail("legacy or unbound agent evidence")
        agent = payload.get("agent")
        agent_authorization_mode = payload.get("authorization_mode", "LEGACY_UNSCOPED")
        if agent_authorization_mode != authorization_mode:
            return fail(f"authorization mode does not match run start for {agent}")
        if payload.get("task_digest") != start_task_digest:
            return fail(f"task digest does not match run start for {agent}")
        if any(
            prior.get("authorization_mode", "LEGACY_UNSCOPED") != agent_authorization_mode
            for prior in payloads
        ):
            return fail("authorization mode is inconsistent across agents")
        expected_capability = EXPECTED_CAPABILITIES.get(agent)
        if authorization_mode == "NINA_ALLOWLIST":
            authorized = start_authorized
            if payload.get("authorized_capabilities") != authorized:
                return fail(f"NINA authorization evidence does not match run start for {agent}")
            authorization_snapshot = tuple(authorized)
            if any(
                prior.get("authorization_mode") != agent_authorization_mode
                or tuple(prior.get("authorized_capabilities", ())) != authorization_snapshot
                for prior in payloads
            ):
                return fail("NINA authorization evidence is inconsistent across agents")
            expected_capability = {
                "codeact": "executed_safe_expression" if "safe_expression" in authorized else "not_invoked",
                "react": "reason_act_observe",
                "agentic_rag": "not_invoked",
                "mcp_tool_use": "invoked_tool" if "local_mcp_tool_registry.sha256" in authorized else "not_invoked",
                "self_reflection": "checked_previous_output",
                "multi_agent": "aggregated_agent_outputs",
            }.get(agent)
            if expected_invocation_type == "real_llm" and "llm_agent" not in authorized:
                return fail("real LLM invocation expected without llm_agent authorization")
            if payload.get("invocation_type") == "real_llm" and "llm_agent" not in authorized:
                return fail(f"unauthorized real LLM invocation recorded for {agent}")
            if ("llm_agent" in authorized
                    and (payload.get("invocation_type") != "real_llm"
                         or not isinstance(payload.get("response_id"), str)
                         or not payload["response_id"])):
                return fail(f"authorized LLM capability did not produce a real response for {agent}")
        elif authorization_mode == "LEGACY_UNSCOPED":
            if payload.get("authorized_capabilities") not in (None, []):
                return fail(f"legacy agent record unexpectedly carries an allowlist for {agent}")
        else:
            return fail(f"unknown authorization mode for {agent}")
        required = {
            "capability", "tool", "tool_output", "result", "status",
            "agent_instance_id", "execution_boundary", "context_digest",
            "invocation_type", "model", "provider", "task_digest",
            "input_digest", "model_output_digest", "model_output_role",
            "action_result_source",
        }
        if not required.issubset(payload):
            return fail(f"execution evidence incomplete for {agent}")
        if payload.get("commit") != expected_commit:
            return fail(f"runtime commit provenance mismatch for {agent}")
        if payload.get("status") != "RECORDED":
            return fail(f"agent evidence was not producer-recorded for {agent}")
        if (payload.get("model_output_role") != "advisory_only"
                or payload.get("action_result_source") != "registered_capability"):
            return fail(f"model/action provenance is ambiguous for {agent}")
        for digest_key in ("context_digest", "task_digest", "input_digest", "model_output_digest"):
            digest_value = payload.get(digest_key)
            if (not isinstance(digest_value, str) or len(digest_value) != 64
                    or any(character not in "0123456789abcdef" for character in digest_value)):
                return fail(f"invalid {digest_key} for {agent}")
        if agent == "self_reflection" and payload.get("tool_output") != "PASS":
            return fail("self-reflection did not pass")
        if payload.get("capability") != expected_capability:
            return fail(f"unexpected capability for {agent}")
        if payload.get("execution_boundary") != execution_boundary:
            return fail(f"agent execution boundary does not match run start for {agent}")
        if execution_boundary == "isolated_worker_container_v1":
            try:
                uuid.UUID(payload.get("worker_request_id", ""))
            except (ValueError, TypeError, AttributeError):
                return fail(f"isolated worker request identity is invalid for {agent}")
            response_digest = payload.get("worker_response_digest")
            if (payload.get("worker_protocol") != "ola.agent-worker.v1"
                    or payload.get("worker_profile") != "ola-agent-worker-unprivileged-v1"
                    or not isinstance(response_digest, str) or len(response_digest) != 64
                    or any(character not in "0123456789abcdef" for character in response_digest)):
                return fail(f"isolated worker provenance is incomplete for {agent}")
            prior_execution = [
                {
                    "agent": prior.get("agent"),
                    "capability": prior.get("capability"),
                    "tool_output": prior.get("tool_output"),
                }
                for prior in payloads[:-1]
            ]
            expected_prior_execution_digest = hashlib.sha256(
                json.dumps(
                    prior_execution, sort_keys=True, separators=(",", ":"),
                    ensure_ascii=False,
                ).encode("utf-8")
            ).hexdigest()
            attestation_ok, attestation_reason = verify_worker_attestation(
                payload, agent,
                expected_prior_execution_digest=expected_prior_execution_digest,
            )
            if not attestation_ok:
                return fail(f"{attestation_reason} for {agent}")
            worker_instance_ids.add(payload.get("worker_instance_id"))
        invocation = {
            "provider": payload["provider"],
            "model": payload["model"],
            "invocation_type": payload["invocation_type"],
        }
        if expected_invocation_type == "real_llm" and not payload.get("response_id"):
            return fail(f"missing real LLM response id for {agent}")
        if invocation != expected_invocation:
            return fail(f"unexpected invocation metadata for {agent}")
        instance_ids.add(payload["agent_instance_id"])
        context_digests.add(payload["context_digest"])
        invocations[agent] = invocation
        capabilities[agent] = payload["capability"]

    if len(instance_ids) != len(ROLES):
        return fail("agent instance identities are not unique")
    if len(context_digests) != len(ROLES):
        return fail("agent contexts are not unique")
    if (execution_boundary == "isolated_worker_container_v1"
            and len(worker_instance_ids) != 1):
        return fail("agent run spans multiple worker process instances")

    if expected_task is not None:
        expected_task_digest = hashlib.sha256(expected_task.encode("utf-8")).hexdigest()
        for payload in payloads:
            # New evidence stores a commitment, not plaintext task content.
            if payload.get("task_digest") is not None:
                if payload.get("task_digest") != expected_task_digest:
                    return fail("task digest mismatch in execution evidence")
            elif payload.get("task") != expected_task:
                return fail("task mismatch in legacy execution evidence")

    final_result = payloads[-1].get("final_result")
    if expected_result is not None and final_result != expected_result:
        return fail(f"final result mismatch: expected {expected_result!r}, got {final_result!r}")

    codeact_result = payloads[0].get("tool_output")
    if expected_result is not None and codeact_result != expected_result:
        return fail(f"codeact result mismatch: expected {expected_result!r}, got {codeact_result!r}")
    if final_result != codeact_result:
        return fail("final result does not match CodeAct execution result")

    return {
        "status": "VERIFIED",
        "run_id": run_id,
        "commit": expected_commit,
        "task": expected_task,
        "final_result": final_result,
        "agents": ROLES,
        "capabilities": capabilities,
        "agent_instance_count": len(instance_ids),
        "unique_context_count": len(context_digests),
        "execution_boundary": execution_boundary,
        "worker_instance_id": (
            next(iter(worker_instance_ids)) if worker_instance_ids else None
        ),
        "worker_instance_count": len(worker_instance_ids),
        "verifier_boundary": "separate_process",
        "invocations": invocations,
        "evidence_count": len(run_rows),
        "verification_scope": [
            "closed_run_lifecycle",
            "runtime_source_commit_binding",
            "agent_role_order_and_record_structure",
            "capability_labels_and_invocation_metadata",
            "unique_agent_instance_and_context_labels",
            "tenant_evidence_hash_chain_integrity",
            ("worker_response_hmac_body_and_capability_binding"
             if execution_boundary == "isolated_worker_container_v1"
             else "legacy_in_process_no_worker_hmac"),
            ("prior_execution_context_reconstructed_from_previous_evidence"
             if execution_boundary == "isolated_worker_container_v1"
             else "no_worker_prior_execution_context_binding_for_legacy_run"),
            ("single_worker_process_instance_across_all_roles"
             if execution_boundary == "isolated_worker_container_v1"
             else "no_worker_instance_binding_for_legacy_run"),
            "external_expected_result_match" if expected_result is not None else "no_external_expected_result_supplied",
        ],
        "not_established": [
            ("worker_compromise_resistance_between_roles"
             if execution_boundary == "isolated_worker_container_v1"
             else "isolated_or_independent_agent_processes"),
            "semantic_correctness_of_registered_capabilities",
            "model_generated_action_results",
        ],
        "reason": (
            "separate-process verifier checked source binding, record structure, invocation metadata, "
            "worker response HMAC/body/capability/upstream-context binding and Evidence integrity; worker compromise "
            "resistance and capability semantics remain unproven"
            if execution_boundary == "isolated_worker_container_v1"
            else "separate-process verifier checked source binding, record structure, invocation metadata "
                 "and Evidence integrity; this legacy run does not establish isolated agent processes"
        ),
    }


def _emit_runtime_diagnostic(result):
    message = json.dumps(result, sort_keys=True)
    print(message)
    try:
        with open("/proc/1/fd/1", "w", encoding="utf-8") as stream:
            stream.write(f"AGENT_VERIFIER_RESULT={message}\n")
            stream.flush()
    except OSError:
        pass


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--tenant-id", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--expected-commit", default=os.getenv("GITHUB_SHA", "UNKNOWN"))
    parser.add_argument("--expected-task")
    parser.add_argument("--expected-result")
    parser.add_argument("--db-path", default=os.getenv("OLA_EG_DB_PATH", "/data/ola.db"))
    parser.add_argument("--expected-provider", default="local")
    parser.add_argument("--expected-model", default="deterministic-runtime-v1")
    parser.add_argument("--expected-invocation-type", default="local_deterministic_model")
    args = parser.parse_args()
    result = verify(
        args.tenant_id,
        args.run_id,
        args.expected_commit,
        args.expected_task,
        args.expected_result,
        args.db_path,
        args.expected_provider,
        args.expected_model,
        args.expected_invocation_type,
    )
    _emit_runtime_diagnostic(result)
    sys.exit(0 if result["status"] == "VERIFIED" else 1)


if __name__ == "__main__":
    main()
