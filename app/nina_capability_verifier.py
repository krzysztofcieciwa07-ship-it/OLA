"""Independent, read-only verifier for NINA capability lifecycle evidence."""
import hashlib
import json
import re
import uuid

from .igor_evidence_verifier import verify_chain, trusted_record
from .nina_capability_runtime import SUPPORTED_CAPABILITIES


_HASH = re.compile(r"^[0-9a-f]{64}$")
_COMMIT = re.compile(r"^[0-9a-f]{40}$")
_LIFECYCLE_PREFIX = "execution.nina."


def _digest(value):
    encoded = json.dumps(
        value, sort_keys=True, ensure_ascii=False, separators=(",", ":"),
        allow_nan=False,
    )
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _blocked(reason, **details):
    return {"status": "BLOCK", "reason": reason, **details}


def verify_nina_capability_run(
    records, *, tenant_id, run_id, expected_commit, expected_task_digest,
    expected_tools,
):
    """Verify a full tenant chain and one exact NINA run without modifying it."""
    if not isinstance(records, (list, tuple)) or not records:
        return {"status": "UNKNOWN", "reason": "full tenant evidence chain is empty"}
    if not isinstance(tenant_id, str) or not tenant_id:
        return _blocked("expected tenant identity is invalid")
    if not isinstance(run_id, str) or not run_id:
        return _blocked("expected run identity is invalid")
    if not isinstance(expected_commit, str) or _COMMIT.fullmatch(expected_commit) is None:
        return _blocked("expected source commit is invalid")
    if not isinstance(expected_task_digest, str) or _HASH.fullmatch(expected_task_digest) is None:
        return _blocked("expected task digest is invalid")
    if (
        not isinstance(expected_tools, (list, tuple))
        or not expected_tools
        or any(not isinstance(tool, str) or not tool for tool in expected_tools)
        or len(set(expected_tools)) != len(expected_tools)
    ):
        return _blocked("expected capability set is invalid")
    if any(tool not in SUPPORTED_CAPABILITIES for tool in expected_tools):
        return _blocked("expected capability set contains an unregistered capability")

    chain_ok, chain_reason = verify_chain(records)
    if not chain_ok:
        return _blocked("tenant hash chain failed independent verification", chain_reason=chain_reason)
    if any(record.get("tenant_id") != tenant_id for record in records):
        return _blocked("full evidence chain crossed tenant boundary")

    expected = list(expected_tools)
    tools_digest = _digest(expected)
    selected = []
    for record in records:
        record_type = record.get("record_type")
        if not isinstance(record_type, str) or not record_type.startswith(_LIFECYCLE_PREFIX):
            continue
        try:
            payload = json.loads(record.get("payload_json", ""))
        except (TypeError, ValueError, RecursionError):
            return _blocked("NINA lifecycle payload is malformed")
        if isinstance(payload, dict) and payload.get("run_id") == run_id:
            selected.append((record, payload))

    if not selected:
        return {"status": "UNKNOWN", "reason": "NINA lifecycle evidence is missing"}
    for record, _payload in selected:
        if not trusted_record(record):
            return _blocked("NINA lifecycle record is not trusted", record_id=record.get("id"))

    selected_types = [record["record_type"] for record, _ in selected]
    expected_types = ["execution.nina.run.start"]
    for _tool in expected:
        expected_types.extend([
            "execution.nina.capability.started",
            "execution.nina.capability.completed",
        ])
    expected_types.append("execution.nina.run.end")
    if selected_types != expected_types:
        return _blocked(
            "NINA lifecycle event sequence or cardinality mismatch",
            observed_types=selected_types,
            expected_types=expected_types,
        )

    start_record, start = selected[0]
    end_record, end = selected[-1]
    if start.get("status") != "STARTED":
        return _blocked("NINA run start status is invalid")
    if start.get("tenant_id") != tenant_id:
        return _blocked("NINA run-start tenant binding mismatch")
    if (
        start.get("source_commit") != expected_commit
        or start.get("task_digest") != expected_task_digest
        or start.get("requested_tools") != expected
        or start.get("requested_tools_digest") != tools_digest
    ):
        return _blocked("NINA run-start contract binding mismatch")

    effects = []
    response_ids = []
    for ordinal, capability in enumerate(expected):
        started_record, started = selected[1 + ordinal * 2]
        completed_record, completed = selected[2 + ordinal * 2]
        if started_record["seq"] >= completed_record["seq"]:
            return _blocked("capability completion precedes its start", capability=capability)
        for payload in (started, completed):
            if (
                payload.get("tenant_id") != tenant_id
                or payload.get("run_id") != run_id
                or payload.get("source_commit") != expected_commit
                or payload.get("task_digest") != expected_task_digest
                or payload.get("requested_tools_digest") != tools_digest
                or payload.get("requested_tools") != expected
                or payload.get("capability") != capability
                or type(payload.get("ordinal")) is not int
                or payload.get("ordinal") != ordinal
            ):
                return _blocked("capability event binding mismatch", capability=capability)

        effect_id = started.get("effect_id")
        if not isinstance(effect_id, str):
            return _blocked("capability effect id is missing", capability=capability)
        try:
            if str(uuid.UUID(effect_id)) != effect_id:
                raise ValueError("noncanonical UUID")
        except (ValueError, TypeError, AttributeError):
            return _blocked("capability effect id is malformed", capability=capability)
        if completed.get("effect_id") != effect_id or effect_id in effects:
            return _blocked("capability effect pairing or uniqueness failed", capability=capability)
        if not isinstance(completed.get("output_digest"), str) or _HASH.fullmatch(completed["output_digest"]) is None:
            return _blocked("capability output digest is malformed", capability=capability)

        invocation_type = completed.get("invocation_type")
        if capability == "llm_agent":
            provider = completed.get("provider")
            model = completed.get("model")
            response_id = completed.get("response_id")
            if (
                invocation_type != "real_llm"
                or not isinstance(provider, str) or not provider.strip()
                or not isinstance(model, str) or not model.strip()
                or not isinstance(response_id, str) or not response_id.strip()
                or response_id in response_ids
            ):
                return _blocked("real LLM response provenance is incomplete", capability=capability)
            prompt_digest = completed.get("prompt_digest")
            if prompt_digest is not None and (
                not isinstance(prompt_digest, str) or _HASH.fullmatch(prompt_digest) is None
            ):
                return _blocked("LLM prompt digest is malformed", capability=capability)
            response_ids.append(response_id)
        elif invocation_type != "capability_only":
            return _blocked("non-LLM capability carries an invalid invocation type", capability=capability)
        effects.append(effect_id)

    if end_record["seq"] <= selected[-2][0]["seq"]:
        return _blocked("NINA run terminal event precedes capability completion")
    if (
        end.get("tenant_id") != tenant_id
        or end.get("run_id") != run_id
        or end.get("source_commit") != expected_commit
        or end.get("task_digest") != expected_task_digest
        or end.get("requested_tools") != expected
        or end.get("requested_tools_digest") != tools_digest
    ):
        return _blocked("NINA terminal event binding mismatch")
    if (
        end.get("status") != "COMPLETED"
        or type(end.get("started_count")) is not int
        or end.get("started_count") != len(expected)
        or type(end.get("completed_count")) is not int
        or end.get("completed_count") != len(expected)
        or type(end.get("failed_count")) is not int
        or end.get("failed_count") != 0
        or end.get("effect_ids") != effects
    ):
        return _blocked("NINA terminal counters or effect set mismatch")

    return {
        "status": "VERIFIED",
        "reason": "full tenant chain and exact NINA capability lifecycle verified",
        "tenant_id": tenant_id,
        "run_id": run_id,
        "source_commit": expected_commit,
        "task_digest": expected_task_digest,
        "requested_tools": expected,
        "effect_ids": effects,
        "response_ids": response_ids,
        "event_count": len(selected),
        "first_seq": start_record["seq"],
        "last_seq": end_record["seq"],
        "tip_hash": records[-1].get("record_hash"),
        "verification_scope": [
            "full_tenant_hash_chain",
            "tenant_run_task_and_source_binding",
            "exact_capability_set_and_order",
            "unique_started_completed_effect_pairing",
            "terminal_lifecycle_and_exact_counters",
            "real_llm_response_provenance",
        ],
    }
