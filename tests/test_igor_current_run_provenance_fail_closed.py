"""Regression tests: IGOR must reject incomplete or contradictory same-run provenance."""

import pytest

from app.hashchain import compute_record_hash_v2, sealed_payload_json
from app.igor import IgorVerifier


TENANT_ID = "tenant-igor-provenance"
RUN_ID = "run-igor-provenance"
EXPECTED_COMMIT = "source-sha-expected"
EXPECTED_TASK = "Calculate 17 * 23"
EXPECTED_RESULT = "391"
EXPECTED_PROVIDER = "ollama"
EXPECTED_MODEL = "qwen2.5:0.5b-instruct"
RECORD_TYPE = "provenance.runtime"
_MISSING = object()


def _payload(**overrides):
    value = {
        "run_id": RUN_ID,
        "commit": EXPECTED_COMMIT,
        "task": EXPECTED_TASK,
        "result": EXPECTED_RESULT,
        "provider": EXPECTED_PROVIDER,
        "model": EXPECTED_MODEL,
        "invocation_type": "real_llm",
        "response_ids": ["ollama:response-1"],
    }
    value.update(overrides)
    return value


def _records(*payloads, record_types=None):
    if record_types is None:
        record_types = [RECORD_TYPE] * len(payloads)
    if len(record_types) != len(payloads):
        raise ValueError("one record type is required for every payload")

    previous_hash = "0" * 64
    records = []
    for seq, (payload, record_type) in enumerate(zip(payloads, record_types)):
        payload_json = sealed_payload_json(record_type, payload)
        record = {
            "id": f"evidence-{seq}",
            "tenant_id": TENANT_ID,
            "seq": seq,
            "prev_hash": previous_hash,
            "record_type": record_type,
            "payload_json": payload_json,
        }
        record["record_hash"] = compute_record_hash_v2(
            TENANT_ID,
            seq,
            previous_hash,
            record_type,
            "ola_runtime",
            payload_json,
        )
        records.append(record)
        previous_hash = record["record_hash"]
    return records


def _verify(records):
    return IgorVerifier().verify_records(
        records,
        EXPECTED_COMMIT,
        EXPECTED_TASK,
        EXPECTED_RESULT,
        expected_provider=EXPECTED_PROVIDER,
        expected_model=EXPECTED_MODEL,
        expected_run_id=RUN_ID,
    )


def _mutated_payload(field, value):
    payload = _payload()
    if value is _MISSING:
        payload.pop(field, None)
    else:
        payload[field] = value
    return payload


@pytest.mark.parametrize(
    ("field", "bad_value", "expected_reason"),
    [
        ("commit", "attacker-source-sha", "commit provenance mismatch"),
        ("commit", None, "commit provenance mismatch"),
        ("commit", _MISSING, "commit provenance mismatch"),
        ("provider", "untrusted-provider", "provider provenance mismatch"),
        ("provider", None, "provider provenance mismatch"),
        ("provider", _MISSING, "provider provenance mismatch"),
        ("invocation_type", "synthetic", "provider provenance mismatch"),
        ("invocation_type", _MISSING, "provider provenance mismatch"),
        ("model", "untrusted-model", "model provenance mismatch"),
        ("model", None, "model provenance mismatch"),
        ("model", _MISSING, "model provenance mismatch"),
    ],
    ids=[
        "conflicting-commit", "null-commit", "missing-commit",
        "conflicting-provider", "null-provider", "missing-provider",
        "non-real-invocation", "missing-invocation-type",
        "conflicting-model", "null-model", "missing-model",
    ],
)
def test_igor_blocks_incomplete_or_contradictory_same_run_provenance(
    field, bad_value, expected_reason
):
    records = _records(_payload(), _mutated_payload(field, bad_value))

    verdict = _verify(records)

    assert verdict.status == "BLOCK"
    assert verdict.reason == expected_reason
    assert verdict.checks["chain"] is True


@pytest.mark.parametrize(
    "agent_record_type",
    [
        "agent.codeact",
        "agent.react",
        "agent.agentic_rag",
        "agent.mcp_tool_use",
        "agent.self_reflection",
        "agent.multi_agent",
    ],
)
def test_igor_blocks_agent_event_when_its_source_commit_is_missing(agent_record_type):
    agent_event = {
        "run_id": RUN_ID,
        "task": EXPECTED_TASK,
        "result": EXPECTED_RESULT,
        # No commit/provider/model fields: every agent event is source-bearing.
    }
    records = _records(
        _payload(),
        agent_event,
        record_types=["provenance.runtime", agent_record_type],
    )

    verdict = _verify(records)

    assert verdict.status == "BLOCK"
    assert verdict.reason == "commit provenance mismatch"
    assert verdict.checks["chain"] is True


def test_igor_ignores_non_source_revenue_event_metadata_for_commit_binding():
    revenue_event = {
        "run_id": RUN_ID,
        "task": EXPECTED_TASK,
        "result": EXPECTED_RESULT,
        "invocation_type": "real_llm",
        "status": "COMPLETED",
    }
    records = _records(
        _payload(),
        revenue_event,
        record_types=["provenance.runtime", "revenue.execution_completed"],
    )

    verdict = _verify(records)

    assert verdict.status == "VERIFIED"
    assert verdict.checks["chain"] is True
    assert verdict.checks["commit"] is True
    assert verdict.checks["provider"] is True
    assert verdict.checks["model"] is True


def test_igor_accepts_source_bound_agent_event_without_provider_metadata():
    agent_event = {
        "run_id": RUN_ID,
        "commit": EXPECTED_COMMIT,
        "task": EXPECTED_TASK,
        "result": EXPECTED_RESULT,
        # Source binding is present; invocation metadata remains on provenance.runtime.
    }
    records = _records(
        _payload(),
        agent_event,
        record_types=["provenance.runtime", "agent.codeact"],
    )

    verdict = _verify(records)

    assert verdict.status == "VERIFIED"
    assert verdict.checks["chain"] is True
    assert verdict.checks["commit"] is True
    assert verdict.checks["provider"] is True
    assert verdict.checks["model"] is True


def test_igor_verifies_multiple_records_with_consistent_current_run_provenance():
    records = _records(
        _payload(),
        _payload(response_ids=["ollama:response-2"]),
    )

    verdict = _verify(records)

    assert verdict.status == "VERIFIED"
    assert verdict.checks["chain"] is True
    assert verdict.checks["commit"] is True
    assert verdict.checks["provider"] is True
    assert verdict.checks["model"] is True
    assert verdict.evidence_ids == ("evidence-0", "evidence-1")

def test_igor_does_not_accept_task_and_result_from_unrelated_privileged_event():
    runtime_payload = _payload(task="Different task", result="not-391")
    unrelated_revenue_event = {
        "run_id": RUN_ID,
        "task": EXPECTED_TASK,
        "result": EXPECTED_RESULT,
    }
    records = _records(
        runtime_payload,
        unrelated_revenue_event,
        record_types=["provenance.runtime", "revenue.execution_completed"],
    )

    verdict = _verify(records)

    assert verdict.status == "BLOCK"
    assert verdict.reason == "task mismatch"


def test_igor_requires_task_and_result_to_share_a_source_bound_record():
    runtime_payload = _payload(result="not-391")
    agent_payload = {
        "run_id": RUN_ID,
        "commit": EXPECTED_COMMIT,
        "task": "Different task",
        "result": EXPECTED_RESULT,
    }
    records = _records(
        runtime_payload,
        agent_payload,
        record_types=["provenance.runtime", "agent.codeact"],
    )

    verdict = _verify(records)

    assert verdict.status == "BLOCK"
    assert verdict.reason == "task/result binding mismatch"


@pytest.mark.parametrize(
    "response_ids",
    [
        None,
        "ollama:response-1",
        [None],
        [""],
        [123],
        ["duplicate", "duplicate"],
    ],
)
def test_igor_blocks_malformed_real_llm_response_id_shapes(response_ids):
    records = _records(_payload(response_ids=response_ids))

    verdict = _verify(records)

    assert verdict.status == "BLOCK"
    assert verdict.reason == "malformed real LLM response ids"

