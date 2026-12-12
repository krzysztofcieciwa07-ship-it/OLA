import base64
import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.evidence_v5 import KeyringV5, seal_payload_v5, sign_record_v5
from scripts.verify_agent_runtime import verify_hash_chain

KEY = b"ola-v5-runtime-verifier-integration-test-key-32-bytes"
KEY_ID = "runtime-v5-test-k1"
TENANT = str(uuid.uuid4())
RUN_ID = "v5-business-run-1"
ROLES = ["codeact", "react", "agentic_rag", "mcp_tool_use", "self_reflection", "multi_agent"]
CAPABILITIES = {
    "codeact": "validated_invoice_math",
    "react": "reason_act_observe",
    "agentic_rag": "retrieved_controlled_policy",
    "mcp_tool_use": "invoked_tool",
    "self_reflection": "checked_previous_output",
    "multi_agent": "aggregated_agent_outputs",
}
INVOICE = {
    "invoice_id": "INV-V5-001",
    "supplier": "TEST-SUPPLIER",
    "currency": "EUR",
    "net": 1000.0,
    "vat_rate": 0.21,
}


def _ring():
    return KeyringV5({KEY_ID: KEY}, KEY_ID)


def _environment():
    return {
        "OLA_EVIDENCE_V5_KEYRING_JSON": json.dumps({
            KEY_ID: base64.b64encode(KEY).decode("ascii"),
        }),
        "OLA_EVIDENCE_V5_ACTIVE_KEY_ID": KEY_ID,
    }


def _record(record_type, payload, seq, previous):
    record_id = str(uuid.uuid4())
    payload_json = seal_payload_v5(record_type, payload, _ring())
    record = {
        "id": record_id,
        "tenant_id": TENANT,
        "seq": seq,
        "prev_hash": previous,
        "record_type": record_type,
        "payload_json": payload_json,
    }
    record["record_hash"] = sign_record_v5(record, _ring())
    return record


def _business_records():
    canonical_invoice = json.dumps(
        INVOICE, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    )
    task = "INVOICE_JSON:" + canonical_invoice
    final_result = {
        "invoice_id": INVOICE["invoice_id"],
        "supplier": INVOICE["supplier"],
        "currency": INVOICE["currency"],
        "net": 1000.0,
        "vat": 210.0,
        "gross": 1210.0,
        "payment_decision": "APPROVE_FOR_TEST_TRANSFER",
        "transfer_amount": 1210.0,
        "transfer_status": "READY_NOT_SENT",
    }
    previous = "0" * 64
    records = []
    for seq, role in enumerate(ROLES):
        payload = {
            "run_id": RUN_ID,
            "agent": role,
            "task": task,
            "status": "RECORDED",
            "capability": CAPABILITIES[role],
            "execution_boundary": "in_process",
            "provider": "local",
            "model": "deterministic-business-runtime-v1",
            "invocation_type": "local_deterministic_model",
            "agent_instance_id": str(uuid.uuid4()),
            "context_digest": hashlib.sha256(f"context-{role}".encode()).hexdigest(),
            "tool_output": "RECORDED",
        }
        if role == "codeact":
            payload["tool_output"] = {"net": 1000.0, "vat": 210.0, "gross": 1210.0}
        elif role == "agentic_rag":
            payload["tool_output"] = {"policy": "TEST-BE-VAT", "vat_rate": 0.21}
        elif role == "self_reflection":
            payload["tool_output"] = "PASS"
        elif role == "multi_agent":
            payload["final_result"] = final_result
        record = _record(f"agent.{role}", payload, seq, previous)
        records.append(record)
        previous = record["record_hash"]
    return records


def _write_sqlite(path, records):
    with sqlite3.connect(path) as db:
        db.execute("""
            CREATE TABLE evidence_records (
                id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                seq INTEGER NOT NULL,
                record_type TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                record_hash TEXT NOT NULL,
                UNIQUE (tenant_id, seq)
            )
        """)
        db.executemany("""
            INSERT INTO evidence_records
                (id, tenant_id, seq, record_type, payload_json, prev_hash, record_hash)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, [
            (r["id"], r["tenant_id"], r["seq"], r["record_type"],
             r["payload_json"], r["prev_hash"], r["record_hash"])
            for r in records
        ])


def test_agent_runtime_verifier_projects_and_authenticates_the_v5_record_id(monkeypatch):
    for name, value in _environment().items():
        monkeypatch.setenv(name, value)
    record = _record("agent.codeact", {"run_id": RUN_ID, "agent": "codeact"}, 0, "0" * 64)
    row = (
        record["tenant_id"], record["seq"], record["record_type"],
        record["payload_json"], record["prev_hash"], record["record_hash"],
        record["id"],
    )

    assert verify_hash_chain([row]) == (True, "ok")

    substituted = (*row[:-1], str(uuid.uuid4()))
    valid, _ = verify_hash_chain([substituted])
    assert valid is False


def test_business_invoice_cli_verifies_the_stored_v5_record_ids(tmp_path):
    records = _business_records()
    db_path = tmp_path / "ola-v5-business.sqlite"
    _write_sqlite(db_path, records)
    env = os.environ.copy()
    env.update(_environment())

    result = subprocess.run(
        [
            sys.executable,
            "scripts/verify_business_invoice.py",
            "--db", str(db_path),
            "--tenant-id", TENANT,
            "--run-id", RUN_ID,
            "--invoice-json", json.dumps(INVOICE, sort_keys=True, separators=(",", ":")),
        ],
        capture_output=True,
        text=True,
        env=env,
        cwd=Path(__file__).resolve().parents[1],
    )
    assert result.returncode == 0, result.stdout + result.stderr
    proof = json.loads(result.stdout.strip())
    assert proof["status"] == "VERIFIED"
    assert proof["evidence_count"] == 6


def test_business_invoice_cli_blocks_a_substituted_v5_record_id(tmp_path):
    records = _business_records()
    records[2]["id"] = str(uuid.uuid4())
    db_path = tmp_path / "ola-v5-business-mutated.sqlite"
    _write_sqlite(db_path, records)
    env = os.environ.copy()
    env.update(_environment())

    result = subprocess.run(
        [
            sys.executable,
            "scripts/verify_business_invoice.py",
            "--db", str(db_path),
            "--tenant-id", TENANT,
            "--run-id", RUN_ID,
            "--invoice-json", json.dumps(INVOICE, sort_keys=True, separators=(",", ":")),
        ],
        capture_output=True,
        text=True,
        env=env,
        cwd=Path(__file__).resolve().parents[1],
    )
    assert result.returncode != 0
    assert "record hash mismatch" in result.stderr


def _agent_runtime_records():
    expected_commit = "d" * 40
    task = "Calculate 17 * 23 and return the verified result."
    previous = "0" * 64
    run_id = "v5-agent-runtime-run-1"
    start = _record("execution.run.start", {
        "run_id": run_id,
        "source_commit": expected_commit,
        "task_digest": hashlib.sha256(task.encode()).hexdigest(),
        "authorization_mode": "LEGACY_UNSCOPED",
        "authorized_capabilities": None,
    }, 0, previous)
    records = [start]
    previous = start["record_hash"]
    for seq, role in enumerate(ROLES, start=1):
        payload = {
            "run_id": run_id,
            "agent": role,
            "commit": expected_commit,
            "status": "RECORDED",
            "capability": {
                "codeact": "executed_safe_expression",
                "react": "reason_act_observe",
                "agentic_rag": "retrieved_prior_evidence",
                "mcp_tool_use": "invoked_tool",
                "self_reflection": "checked_previous_output",
                "multi_agent": "aggregated_agent_outputs",
            }[role],
            "tool": role,
            "tool_output": "391",
            "result": "391",
            "agent_instance_id": str(uuid.uuid4()),
            "execution_boundary": "in_process",
            "context_digest": hashlib.sha256(f"agent-context-{role}".encode()).hexdigest(),
            "invocation_type": "local_deterministic_model",
            "model": "deterministic-runtime-v1",
            "provider": "local",
            "task_digest": hashlib.sha256(task.encode()).hexdigest(),
            "input_digest": hashlib.sha256(f"input-{role}".encode()).hexdigest(),
            "model_output_digest": hashlib.sha256(f"output-{role}".encode()).hexdigest(),
            "model_output_role": "advisory_only",
            "action_result_source": "registered_capability",
        }
        if role == "self_reflection":
            payload["tool_output"] = "PASS"
        if role == "multi_agent":
            payload["final_result"] = "391"
        record = _record(f"agent.{role}", payload, seq, previous)
        records.append(record)
        previous = record["record_hash"]
    end = _record("execution.run.end", {
        "run_id": run_id,
        "status": "COMPLETED",
        "completed_agent_count": len(ROLES),
    }, len(ROLES) + 1, previous)
    records.append(end)
    return records, expected_commit


def test_agent_runtime_cli_verifies_a_complete_v5_execution(tmp_path):
    records, expected_commit = _agent_runtime_records()
    db_path = tmp_path / "ola-v5-agent-runtime.sqlite"
    _write_sqlite(db_path, records)
    env = os.environ.copy()
    env.update(_environment())

    result = subprocess.run(
        [
            sys.executable,
            "scripts/verify_agent_runtime.py",
            "--tenant-id", TENANT,
            "--run-id", "v5-agent-runtime-run-1",
            "--expected-commit", expected_commit,
            "--expected-result", "391",
            "--db-path", str(db_path),
        ],
        capture_output=True,
        text=True,
        env=env,
        cwd=Path(__file__).resolve().parents[1],
    )
    assert result.returncode == 0, result.stdout + result.stderr
    proof = json.loads(result.stdout.strip())
    assert proof["status"] == "VERIFIED"
    assert proof["evidence_count"] == 6

def test_agent_runtime_cli_rejects_missing_terminal_lifecycle(tmp_path):
    records, expected_commit = _agent_runtime_records()
    records = [record for record in records if record["record_type"] != "execution.run.end"]
    db_path = tmp_path / "ola-v5-agent-runtime-missing-end.sqlite"
    _write_sqlite(db_path, records)
    env = os.environ.copy()
    env.update(_environment())

    result = subprocess.run(
        [
            sys.executable,
            "scripts/verify_agent_runtime.py",
            "--tenant-id", TENANT,
            "--run-id", "v5-agent-runtime-run-1",
            "--expected-commit", expected_commit,
            "--expected-result", "391",
            "--db-path", str(db_path),
        ],
        capture_output=True,
        text=True,
        env=env,
        cwd=Path(__file__).resolve().parents[1],
    )
    assert result.returncode != 0
    proof = json.loads(result.stdout.strip())
    assert proof["status"] == "BLOCK"
    assert proof["reason"] == "complete run lifecycle evidence is required"


def _nina_agent_runtime_records(*, real_llm=True, authorized=None):
    expected_commit = "e" * 40
    task = "Calculate 17 * 23 and return the exact verified result 391."
    authorized = ["safe_expression", "llm_agent"] if authorized is None else list(authorized)
    previous = "0" * 64
    start = _record("execution.run.start", {
        "run_id": "v5-nina-allowlist-run-1",
        "source_commit": expected_commit,
        "task_digest": hashlib.sha256(task.encode()).hexdigest(),
        "authorization_mode": "NINA_ALLOWLIST",
        "authorized_capabilities": authorized,
    }, 0, previous)
    records = [start]
    previous = start["record_hash"]
    capabilities = {
        "codeact": "executed_safe_expression" if "safe_expression" in authorized else "not_invoked",
        "react": "reason_act_observe",
        "agentic_rag": "not_invoked",
        "mcp_tool_use": "not_invoked",
        "self_reflection": "checked_previous_output",
        "multi_agent": "aggregated_agent_outputs",
    }
    for seq, role in enumerate(ROLES):
        tool_output = {
            "codeact": "391" if "safe_expression" in authorized else "NOT_REQUESTED",
            "react": "reason_act_observe",
            "agentic_rag": "NOT_REQUESTED",
            "mcp_tool_use": "NOT_REQUESTED",
            "self_reflection": "PASS",
            "multi_agent": "aggregated",
        }[role]
        payload = {
            "run_id": "v5-nina-allowlist-run-1",
            "agent": role,
            "commit": expected_commit,
            "status": "RECORDED",
            "capability": capabilities[role],
            "tool": role,
            "tool_output": tool_output,
            "result": "391",
            "agent_instance_id": str(uuid.uuid4()),
            "execution_boundary": "in_process",
            "context_digest": hashlib.sha256(f"nina-context-{role}".encode()).hexdigest(),
            "invocation_type": "real_llm" if ("llm_agent" in authorized and real_llm) else "local_deterministic_model",
            "model": "qwen2.5:0.5b-instruct" if ("llm_agent" in authorized and real_llm) else "deterministic-runtime-v1",
            "provider": "ollama" if ("llm_agent" in authorized and real_llm) else "local",
            "response_id": f"ollama-response-{role}" if ("llm_agent" in authorized and real_llm) else None,
            "task_digest": hashlib.sha256(task.encode()).hexdigest(),
            "input_digest": hashlib.sha256(f"nina-input-{role}".encode()).hexdigest(),
            "model_output_digest": hashlib.sha256(f"nina-output-{role}".encode()).hexdigest(),
            "model_output_role": "advisory_only",
            "action_result_source": "registered_capability",
            "authorization_mode": "NINA_ALLOWLIST",
            "authorized_capabilities": authorized,
        }
        if role == "multi_agent":
            payload["final_result"] = "391"
        record = _record(f"agent.{role}", payload, seq + 1, previous)
        records.append(record)
        previous = record["record_hash"]
    end = _record("execution.run.end", {
        "run_id": "v5-nina-allowlist-run-1",
        "status": "COMPLETED",
        "completed_agent_count": len(ROLES),
    }, len(ROLES) + 1, previous)
    records.append(end)
    return records, expected_commit, task


def test_agent_runtime_cli_rejects_fallback_when_llm_is_authorized(tmp_path):
    records, expected_commit, task = _nina_agent_runtime_records(real_llm=False)
    db_path = tmp_path / "ola-v5-nina-agent-runtime-fallback.sqlite"
    _write_sqlite(db_path, records)
    env = os.environ.copy()
    env.update(_environment())

    result = subprocess.run(
        [
            sys.executable,
            "scripts/verify_agent_runtime.py",
            "--tenant-id", TENANT,
            "--run-id", "v5-nina-allowlist-run-1",
            "--expected-commit", expected_commit,
            "--expected-task", task,
            "--expected-result", "391",
            "--expected-provider", "local",
            "--expected-model", "deterministic-runtime-v1",
            "--expected-invocation-type", "local_deterministic_model",
            "--db-path", str(db_path),
        ],
        capture_output=True,
        text=True,
        env=env,
        cwd=Path(__file__).resolve().parents[1],
    )
    assert result.returncode != 0
    proof = json.loads(result.stdout.strip())
    assert proof["status"] == "BLOCK"
    assert "did not produce a real response" in proof["reason"]


def test_agent_runtime_cli_rejects_empty_nina_allowlist(tmp_path):
    records, expected_commit, task = _nina_agent_runtime_records(
        real_llm=False, authorized=[]
    )
    db_path = tmp_path / "ola-v5-nina-agent-runtime-empty-allowlist.sqlite"
    _write_sqlite(db_path, records)
    env = os.environ.copy()
    env.update(_environment())

    result = subprocess.run(
        [
            sys.executable,
            "scripts/verify_agent_runtime.py",
            "--tenant-id", TENANT,
            "--run-id", "v5-nina-allowlist-run-1",
            "--expected-commit", expected_commit,
            "--expected-task", task,
            "--expected-result", "NOT_REQUESTED",
            "--expected-provider", "local",
            "--expected-model", "deterministic-runtime-v1",
            "--expected-invocation-type", "local_deterministic_model",
            "--db-path", str(db_path),
        ],
        capture_output=True,
        text=True,
        env=env,
        cwd=Path(__file__).resolve().parents[1],
    )
    assert result.returncode != 0
    proof = json.loads(result.stdout.strip())
    assert proof["status"] == "BLOCK"
    assert proof["reason"] == "invalid NINA run-start capability allowlist"


def test_agent_runtime_cli_verifies_real_llm_under_nina_allowlist(tmp_path):
    records, expected_commit, task = _nina_agent_runtime_records()
    db_path = tmp_path / "ola-v5-nina-agent-runtime.sqlite"
    _write_sqlite(db_path, records)
    env = os.environ.copy()
    env.update(_environment())

    result = subprocess.run(
        [
            sys.executable,
            "scripts/verify_agent_runtime.py",
            "--tenant-id", TENANT,
            "--run-id", "v5-nina-allowlist-run-1",
            "--expected-commit", expected_commit,
            "--expected-task", task,
            "--expected-result", "391",
            "--expected-provider", "ollama",
            "--expected-model", "qwen2.5:0.5b-instruct",
            "--expected-invocation-type", "real_llm",
            "--db-path", str(db_path),
        ],
        capture_output=True,
        text=True,
        env=env,
        cwd=Path(__file__).resolve().parents[1],
    )
    assert result.returncode == 0, result.stdout + result.stderr
    proof = json.loads(result.stdout.strip())
    assert proof["status"] == "VERIFIED"
    assert proof["invocations"]["agentic_rag"]["invocation_type"] == "real_llm"

