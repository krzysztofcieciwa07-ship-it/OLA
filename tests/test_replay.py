import json

from app.hashchain import GENESIS_HASH, compute_record_hash, compute_record_hash_v2, sealed_payload_json
from app.replay import build_replay, verify_replay


def _record(seq, run_id="r1", tenant_id="tenant-1", record_type="agent.codeact", status="VERIFIED", payload_override=None):
    payload = payload_override if payload_override is not None else {
        "run_id": run_id,
        "agent": record_type.removeprefix("agent."),
        "input_digest": f"in-{seq}",
        "tool": "safe_expression",
        "status": "RECORDED" if status == "VERIFIED" else status,
        "execution_boundary": "in_process",
        "model_output_role": "advisory_only",
        "action_result_source": "registered_capability",
    }
    payload_json = sealed_payload_json(record_type, payload)
    row = {
        "id": f"e{seq}",
        "tenant_id": tenant_id,
        "seq": seq,
        "record_type": record_type,
        "payload_json": payload_json,
        "prev_hash": GENESIS_HASH if seq == 0 else "",
        "record_hash": "",
    }
    if seq:
        previous = _record(seq - 1, run_id=run_id, tenant_id=tenant_id, record_type=record_type, status=status)
        row["prev_hash"] = previous["record_hash"]
    row["record_hash"] = compute_record_hash_v2(row["tenant_id"], row["seq"], row["prev_hash"], row["record_type"], "ola_runtime", row["payload_json"])
    return row


def _chain(count=2, run_id="r1", tenant_id="tenant-1"):
    return [_record(seq, run_id=run_id, tenant_id=tenant_id) for seq in range(count)]


def test_replay_verifies_raw_records_and_full_hash_chain():
    rows = _chain(count=2)
    result = verify_replay(rows, expected_run_id="r1", expected_tenant_id="tenant-1", expected_record_count=2, expected_tip_hash=rows[-1]["record_hash"])
    assert result["status"] == "VERIFIED"
    assert result["event_count"] == 2
    assert result["first_seq"] == 0
    assert result["last_seq"] == 1
    assert result["tip_hash"] == rows[-1]["record_hash"]


def test_replay_requires_expected_tip_hash():
    rows = _chain(count=2)
    result = verify_replay(rows, expected_run_id="r1", expected_tenant_id="tenant-1", expected_record_count=2, expected_tip_hash="f" * 64)
    assert result["status"] == "BLOCK"
    assert result["reason"] == "tip hash mismatch"


def test_replay_regression_checks_record_type_and_status():
    rows = _chain(count=2)
    rows[1]["record_type"] = "agent.tampered"
    result = verify_replay(rows, expected_run_id="r1", expected_tenant_id="tenant-1", expected_record_count=2, expected_tip_hash=rows[-1]["record_hash"])
    assert result["status"] == "BLOCK"
    assert result["reason"] == "legacy record type binding mismatch"

    rows = _chain(count=2)
    rows[1]["payload_json"] = sealed_payload_json("agent.codeact", {
        "run_id": "r1", "agent": "codeact", "input_digest": "in-1", "tool": "safe_expression", "status": "BLOCK"
    })
    rows[1]["record_hash"] = compute_record_hash_v2(rows[1]["tenant_id"], rows[1]["seq"], rows[1]["prev_hash"], rows[1]["record_type"], "ola_runtime", rows[1]["payload_json"])
    result = verify_replay(rows, expected_run_id="r1", expected_tenant_id="tenant-1", expected_record_count=2, expected_tip_hash=rows[-1]["record_hash"])
    assert result["status"] == "BLOCK"
    assert result["reason"] == "producer record must be RECORDED, not self-verified"

    rows = _chain(count=2)
    rows[1]["payload_json"] = sealed_payload_json("agent.codeact", {
        "run_id": "r1", "agent": "codeact", "input_digest": "in-1",
        "tool": "safe_expression", "status": "RECORDED",
        "execution_boundary": "independent",
        "model_output_role": "advisory_only",
        "action_result_source": "registered_capability",
    })
    rows[1]["record_hash"] = compute_record_hash_v2(
        rows[1]["tenant_id"], rows[1]["seq"], rows[1]["prev_hash"],
        rows[1]["record_type"], "ola_runtime", rows[1]["payload_json"]
    )
    result = verify_replay(rows, expected_run_id="r1", expected_tenant_id="tenant-1",
                           expected_record_count=2, expected_tip_hash=rows[-1]["record_hash"])
    assert result["status"] == "BLOCK"
    assert result["reason"] == "unexpected agent execution boundary"


def test_replay_blocks_non_dict_payload_without_exception():
    rows = _chain(count=1)
    rows[0]["payload_json"] = json.dumps(["not", "a", "dict"])
    rows[0]["record_hash"] = compute_record_hash(rows[0]["tenant_id"], rows[0]["seq"], rows[0]["prev_hash"], rows[0]["payload_json"])
    result = verify_replay(rows, expected_run_id="r1", expected_tenant_id="tenant-1", expected_record_count=1, expected_tip_hash=rows[-1]["record_hash"])
    assert result["status"] == "BLOCK"
    assert result["reason"] == "payload must be a dict"


def test_replay_uses_existing_verify_chain(monkeypatch):
    rows = _chain(count=2)
    def reject_chain(_records):
        return False, "forced verify_chain failure"
    monkeypatch.setattr("app.replay.verify_chain", reject_chain)
    result = verify_replay(rows, expected_run_id="r1", expected_tenant_id="tenant-1", expected_record_count=2, expected_tip_hash=rows[-1]["record_hash"])
    assert result["status"] == "BLOCK"
    assert result["reason"] == "forced verify_chain failure"


def test_replay_blocks_tampered_record_hash():
    rows = _chain(count=2)
    rows[1]["record_hash"] = "f" * 64
    result = verify_replay(rows, expected_run_id="r1", expected_tenant_id="tenant-1", expected_record_count=2, expected_tip_hash=rows[-1]["record_hash"])
    assert result["status"] == "BLOCK"
    assert result["reason"] == "record hash mismatch"


def test_replay_blocks_tampered_predecessor_hash():
    rows = _chain(count=2)
    rows[1]["prev_hash"] = "e" * 64
    result = verify_replay(rows, expected_run_id="r1", expected_tenant_id="tenant-1", expected_record_count=2, expected_tip_hash=rows[-1]["record_hash"])
    assert result["status"] == "BLOCK"
    assert result["reason"] == "predecessor mismatch"


def test_replay_requires_genesis_hash_at_sequence_zero():
    rows = _chain(count=2)
    rows[0]["prev_hash"] = "1" * 64
    result = verify_replay(rows, expected_run_id="r1", expected_tenant_id="tenant-1", expected_record_count=2, expected_tip_hash=rows[-1]["record_hash"])
    assert result["status"] == "BLOCK"
    assert result["reason"] == "predecessor mismatch"


def test_replay_requires_sequence_to_start_at_zero():
    rows = _chain(count=2)
    rows[0]["seq"] = 1
    result = verify_replay(rows, expected_run_id="r1", expected_tenant_id="tenant-1", expected_record_count=2, expected_tip_hash=rows[-1]["record_hash"])
    assert result["status"] == "BLOCK"
    assert result["reason"] == "sequence mismatch"


def test_replay_blocks_wrong_tenant():
    rows = _chain(count=2)
    result = verify_replay(rows, expected_run_id="r1", expected_tenant_id="tenant-other", expected_record_count=2, expected_tip_hash=rows[-1]["record_hash"])
    assert result["status"] == "BLOCK"
    assert result["reason"] == "tenant provenance mismatch"


def test_replay_blocks_wrong_expected_record_count():
    rows = _chain(count=2)
    result = verify_replay(rows, expected_run_id="r1", expected_tenant_id="tenant-1", expected_record_count=3, expected_tip_hash=rows[-1]["record_hash"])
    assert result["status"] == "BLOCK"
    assert result["reason"] == "record count mismatch"


def test_replay_blocks_wrong_run_id():
    rows = _chain(count=2, run_id="actual-run")
    result = verify_replay(rows, expected_run_id="expected-run", expected_tenant_id="tenant-1", expected_record_count=2, expected_tip_hash=rows[-1]["record_hash"])
    assert result["status"] == "BLOCK"
    assert result["reason"] == "run provenance mismatch"


def test_replay_rejects_empty_records():
    result = verify_replay([], expected_run_id="r1", expected_tenant_id="tenant-1", expected_record_count=0, expected_tip_hash=None)
    assert result["status"] == "UNKNOWN"
    assert result["reason"] == "replay is empty"


def _isolated_worker_replay_rows(*, corrupt_last_prior_digest=False):
    import hashlib
    import uuid

    run_id = "isolated-run"
    tenant_id = "tenant-isolated"
    worker_instance_id = str(uuid.uuid4())
    roles = (
        "codeact", "react", "agentic_rag",
        "mcp_tool_use", "self_reflection", "multi_agent",
    )
    rows = [{
        "id": "run-start",
        "tenant_id": tenant_id,
        "seq": 0,
        "prev_hash": GENESIS_HASH,
        "record_hash": "0" * 64,
        "record_type": "execution.run.start",
        "payload_json": json.dumps({
            "run_id": run_id,
            "execution_boundary": "isolated_worker_container_v1",
        }),
    }]
    prior = []
    for index, role in enumerate(roles, start=1):
        normalized_prior = [
            {
                "agent": item["agent"],
                "capability": item["capability"],
                "tool_output": item["tool_output"],
            }
            for item in prior
        ]
        prior_digest = hashlib.sha256(
            json.dumps(
                normalized_prior, sort_keys=True, separators=(",", ":"),
                ensure_ascii=False,
            ).encode("utf-8")
        ).hexdigest()
        payload = {
            "run_id": run_id,
            "agent": role,
            "capability": f"capability-{role}",
            "tool_output": f"output-{role}",
            "status": "RECORDED",
            "execution_boundary": "isolated_worker_container_v1",
            "worker_request_id": str(uuid.uuid4()),
            "worker_instance_id": worker_instance_id,
            "worker_response_digest": "a" * 64,
            "worker_prior_execution_digest": (
                "f" * 64 if corrupt_last_prior_digest and role == "multi_agent"
                else prior_digest
            ),
            "worker_protocol": "ola.agent-worker.v1",
            "worker_profile": "ola-agent-worker-unprivileged-v1",
            "model_output_role": "advisory_only",
            "action_result_source": "registered_capability",
        }
        rows.append({
            "id": f"agent-{role}",
            "tenant_id": tenant_id,
            "seq": index,
            "prev_hash": "0" * 64,
            "record_hash": "0" * 64,
            "record_type": f"agent.{role}",
            "payload_json": json.dumps(payload),
        })
        prior.append(payload)
    return rows


def test_isolated_worker_replay_reconstructs_prior_execution_digest(monkeypatch):
    import hashlib
    import app.replay as replay_module

    rows = _isolated_worker_replay_rows()
    checked = []

    monkeypatch.setattr(replay_module, "verify_chain", lambda _rows: (True, "ok"))
    monkeypatch.setattr(replay_module, "trusted_record", lambda _record: True)

    def verify_attestation(payload, role, expected_prior_execution_digest=None):
        checked.append((role, expected_prior_execution_digest))
        return (
            payload["worker_prior_execution_digest"] == expected_prior_execution_digest,
            "prior execution digest mismatch",
        )

    monkeypatch.setattr(replay_module, "verify_worker_attestation", verify_attestation)
    result = replay_module.verify_replay(
        rows, expected_run_id="isolated-run", expected_tenant_id="tenant-isolated"
    )

    assert result["status"] == "VERIFIED", result
    assert [role for role, _ in checked] == [
        "codeact", "react", "agentic_rag",
        "mcp_tool_use", "self_reflection", "multi_agent",
    ]
    assert len(checked) == 6
    assert checked[0][1] == hashlib.sha256(b"[]").hexdigest()
    assert checked[-1][1] != hashlib.sha256(b"[]").hexdigest()


def test_isolated_worker_replay_blocks_prior_execution_digest_mismatch(monkeypatch):
    import app.replay as replay_module

    rows = _isolated_worker_replay_rows(corrupt_last_prior_digest=True)
    monkeypatch.setattr(replay_module, "verify_chain", lambda _rows: (True, "ok"))
    monkeypatch.setattr(replay_module, "trusted_record", lambda _record: True)
    monkeypatch.setattr(
        replay_module,
        "verify_worker_attestation",
        lambda payload, role, expected_prior_execution_digest=None: (
            payload["worker_prior_execution_digest"] == expected_prior_execution_digest,
            "prior execution digest mismatch",
        ),
    )

    result = replay_module.verify_replay(
        rows, expected_run_id="isolated-run", expected_tenant_id="tenant-isolated"
    )

    assert result["status"] == "BLOCK"
    assert result["reason"] == "prior execution digest mismatch"
