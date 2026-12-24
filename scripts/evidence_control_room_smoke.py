#!/usr/bin/env python3
"""Real local-LLM preflight for the isolated OLA Evidence Control Room runtime.

This process creates one ephemeral tenant/API key inside the isolated database,
uses the API key only for HTTP headers, and writes sanitized proof artifacts.
It never prints or persists the raw API key or HMAC keyring material.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import secrets
import sys
import time
import urllib.error
import urllib.request
from urllib.parse import quote
import uuid
from datetime import datetime, timezone


APP_ROOT = Path("/app")
if str(APP_ROOT) not in sys.path:
    sys.path.insert(0, str(APP_ROOT))

from sqlalchemy import select  # noqa: E402

from app.api_key_hashing import api_key_fingerprint  # noqa: E402
from app.database import SessionLocal  # noqa: E402
from app.igor_evidence_verifier import verify_chain  # noqa: E402
from app.models import ApiKey, EvidenceRecord, Tenant  # noqa: E402


BASE_URL = "http://127.0.0.1:8000"
OLLAMA_URL = "http://127.0.0.1:11434"
EXPECTED_MODEL = "qwen2.5:0.5b-instruct"
EXPECTED_RESULT = "391"
TASK = "Calculate 17 * 23 and return the exact result."
REQUESTED_TOOLS = ["safe_expression", "llm_agent"]


class PreflightError(RuntimeError):
    pass


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def read_json(path: str, *, timeout: float = 10.0) -> dict:
    request = urllib.request.Request(path, headers={"Accept": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            value = json.loads(response.read())
    except (OSError, TimeoutError, ValueError, urllib.error.URLError) as exc:
        raise PreflightError("required local service did not return valid JSON") from exc
    if not isinstance(value, dict):
        raise PreflightError("local service response must be a JSON object")
    return value


def post_json(path: str, payload: dict, api_key: str, *, timeout: float = 240.0) -> dict:
    body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    request = urllib.request.Request(
        path,
        data=body,
        headers={
            "Accept": "application/json",
            "Content-Type": "application/json",
            "X-API-Key": api_key,
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            value = json.loads(response.read())
    except urllib.error.HTTPError as exc:
        # Do not echo request headers or body. Server detail is bounded and may
        # not contain secrets, but keep the artifact reason generic.
        raise PreflightError(f"NINA endpoint rejected the preflight with HTTP {exc.code}") from None
    except (OSError, TimeoutError, ValueError, urllib.error.URLError):
        raise PreflightError("NINA preflight request failed or timed out; run state must be checked") from None
    if not isinstance(value, dict):
        raise PreflightError("NINA endpoint response must be a JSON object")
    return value


def get_authenticated_json(path: str, api_key: str) -> dict:
    request = urllib.request.Request(
        path,
        headers={"Accept": "application/json", "X-API-Key": api_key},
    )
    try:
        with urllib.request.urlopen(request, timeout=20.0) as response:
            value = json.loads(response.read())
    except urllib.error.HTTPError as exc:
        raise PreflightError(f"authenticated evidence retrieval failed with HTTP {exc.code}") from None
    except (OSError, TimeoutError, ValueError, urllib.error.URLError):
        raise PreflightError("authenticated evidence retrieval did not complete") from None
    if not isinstance(value, dict):
        raise PreflightError("evidence endpoint response must be a JSON object")
    return value


def wait_for_ollama(timeout_seconds: int = 180) -> dict:
    deadline = time.monotonic() + timeout_seconds
    last_error = "not ready"
    while time.monotonic() < deadline:
        try:
            tags = read_json(OLLAMA_URL + "/api/tags", timeout=5.0)
            models = tags.get("models")
            if not isinstance(models, list):
                raise PreflightError("Ollama model inventory is malformed")
            names = {
                item.get("name")
                for item in models
                if isinstance(item, dict) and isinstance(item.get("name"), str)
            }
            if EXPECTED_MODEL in names:
                return {"status": "READY", "model": EXPECTED_MODEL}
            last_error = "expected model tag is not present"
        except PreflightError as exc:
            last_error = str(exc)
        time.sleep(2)
    raise PreflightError("isolated Ollama did not become ready with the expected model: " + last_error)


def create_ephemeral_identity() -> tuple[str, str]:
    tenant_id = str(uuid.uuid4())
    raw_key = "ecr-preflight-" + secrets.token_urlsafe(36)
    with SessionLocal() as db:
        db.add(Tenant(id=tenant_id, name="ecr-preflight-" + tenant_id))
        db.add(
            ApiKey(
                id=str(uuid.uuid4()),
                tenant_id=tenant_id,
                key_hash=api_key_fingerprint(raw_key),
                role="tenant",
            )
        )
        db.commit()
    return tenant_id, raw_key


def load_full_tenant_chain(tenant_id: str) -> list[dict]:
    with SessionLocal() as db:
        rows = db.scalars(
            select(EvidenceRecord)
            .where(EvidenceRecord.tenant_id == tenant_id)
            .order_by(EvidenceRecord.seq.asc())
        ).all()
        return [
            {
                "id": row.id,
                "tenant_id": row.tenant_id,
                "seq": row.seq,
                "record_type": row.record_type,
                "payload_json": row.payload_json,
                "prev_hash": row.prev_hash,
                "record_hash": row.record_hash,
            }
            for row in rows
        ]


def validate_run_response(body: dict) -> tuple[str, dict]:
    run_id = body.get("run_id")
    if not isinstance(run_id, str) or not run_id:
        raise PreflightError("NINA response did not contain a run_id")

    nina = body.get("nina") or {}
    igor = body.get("igor") or {}
    provenance = body.get("provenance") or {}
    replay = body.get("replay_verification") or {}
    status_fields = body.get("status_fields") or {}
    decision = body.get("decision_report") or {}

    checks = {
        "nina": nina.get("status") == "VERIFIED",
        "igor": igor.get("status") == "VERIFIED",
        "provenance": provenance.get("status") == "VERIFIED",
        "replay": replay.get("status") == "VERIFIED",
        "provider": provenance.get("provider") == "ollama",
        "model": provenance.get("model") == EXPECTED_MODEL,
        "invocation_type": provenance.get("invocation_type") == "real_llm",
        "llm_invocations": provenance.get("llm_invocations") == 6,
        "response_ids": len(provenance.get("response_ids") or []) == 6,
        "human_gate_review": status_fields.get("HUMAN_GATE") == "REVIEW",
        "execution_not_promoted": status_fields.get("EXECUTION_ALLOWED") in {"REVIEW", "BLOCK"},
        "human_gate_blocked": (body.get("human_gate") or {}).get("status") == "BLOCK",
    }
    failed = [name for name, passed in checks.items() if not passed]
    if failed:
        raise PreflightError("NINA/IGOR contract checks failed: " + ", ".join(failed))

    evidence_ids = decision.get("evidence_ids")
    if not isinstance(evidence_ids, list) or not evidence_ids:
        raise PreflightError("decision report contains no evidence IDs")
    if any(not isinstance(item, str) or not item for item in evidence_ids):
        raise PreflightError("decision report contains malformed evidence IDs")
    if len(set(evidence_ids)) != len(evidence_ids):
        raise PreflightError("decision report contains duplicate evidence IDs")

    return run_id, {"checks": checks, "evidence_ids": evidence_ids}


def retrieve_run_evidence(evidence_ids: list[str], tenant_id: str, run_id: str, api_key: str) -> tuple[list[dict], dict]:
    records = []
    provenance_record = None
    seen = set()
    for evidence_id in evidence_ids:
        record = get_authenticated_json(
            BASE_URL + "/evidence/" + quote(evidence_id, safe=""),
            api_key,
        )
        if record.get("id") != evidence_id:
            raise PreflightError("evidence endpoint returned a different record ID")
        if record.get("tenant_id") != tenant_id:
            raise PreflightError("evidence record crossed the tenant boundary")
        seq = record.get("seq")
        if type(seq) is not int or seq < 0:
            raise PreflightError("evidence sequence value is invalid")
        for field in ("prev_hash", "record_hash"):
            value = record.get(field)
            if not isinstance(value, str) or len(value) != 64:
                raise PreflightError("evidence hash field is malformed")
        if evidence_id in seen:
            raise PreflightError("duplicate evidence record returned")
        seen.add(evidence_id)

        payload = record.get("payload")
        if not isinstance(payload, dict) or payload.get("run_id") != run_id:
            raise PreflightError("evidence record does not bind to the expected run")
        if record.get("record_type") == "provenance.runtime":
            if provenance_record is not None:
                raise PreflightError("run has multiple provenance.runtime records")
            provenance_record = record
        records.append(record)

    if seen != set(evidence_ids):
        raise PreflightError("evidence ID coverage is incomplete")
    if provenance_record is None:
        raise PreflightError("run evidence is missing provenance.runtime")
    return records, provenance_record


def summarize_run_evidence(records: list[dict]) -> dict:
    agents = []
    execution_error = None
    terminal = None
    provenance = None
    for record in records:
        payload = record.get("payload") or {}
        record_type = record.get("record_type")
        if isinstance(record_type, str) and record_type.startswith("agent."):
            agents.append({
                "seq": record.get("seq"),
                "agent": payload.get("agent"),
                "status": payload.get("status"),
                "provider": payload.get("provider"),
                "model": payload.get("model"),
                "invocation_type": payload.get("invocation_type"),
                "response_id_present": bool(payload.get("response_id")),
            })
        elif record_type == "execution.run.error":
            execution_error = {
                "error_type": payload.get("error_type"),
                "completed_agent_count": payload.get("completed_agent_count"),
            }
        elif record_type == "execution.run.end":
            terminal = {
                "status": payload.get("status"),
                "completed_agent_count": payload.get("completed_agent_count"),
            }
        elif record_type == "provenance.runtime":
            provenance = {
                "provider": payload.get("provider"),
                "model": payload.get("model"),
                "invocation_type": payload.get("invocation_type"),
                "llm_invocations": payload.get("llm_invocations"),
                "response_id_count": len(payload.get("response_ids") or []),
                "result_present": payload.get("result") is not None,
            }
    return {
        "agents": agents,
        "execution_error": execution_error,
        "terminal": terminal,
        "provenance": provenance,
    }

def verify_ui_assets() -> dict:
    web_root = Path(os.environ.get("ECR_WORKSPACE", "/workspace")) / "web"
    assets = {
        "/": ("index.html", "text/html"),
        "/evidence-control-room.mjs": ("evidence-control-room.mjs", "application/javascript"),
        "/evidence-control-room.css": ("evidence-control-room.css", "text/css"),
    }
    proof = {}
    for route, (filename, expected_type) in assets.items():
        local_path = web_root / filename
        if not local_path.is_file():
            raise PreflightError("tracked control-room asset is missing: " + filename)
        expected = local_path.read_bytes()
        request = urllib.request.Request(
            BASE_URL + route,
            headers={"Accept": expected_type},
        )
        try:
            with urllib.request.urlopen(request, timeout=15.0) as response:
                served = response.read(1_000_001)
                headers = response.headers
                status = response.status
        except (OSError, TimeoutError, urllib.error.URLError):
            raise PreflightError("control-room asset route did not return successfully: " + route) from None
        if status != 200 or len(served) > 1_000_000 or served != expected:
            raise PreflightError("served control-room asset differs from the tracked file: " + route)
        if not headers.get("Content-Type", "").startswith(expected_type):
            raise PreflightError("control-room asset has the wrong content type: " + route)
        if headers.get("Cache-Control") != "no-store, private":
            raise PreflightError("control-room asset is not no-store: " + route)
        if headers.get("X-Content-Type-Options") != "nosniff":
            raise PreflightError("control-room asset lacks nosniff: " + route)
        if headers.get("Referrer-Policy") != "no-referrer":
            raise PreflightError("control-room asset has an unsafe referrer policy: " + route)
        if headers.get("Cross-Origin-Resource-Policy") != "same-origin":
            raise PreflightError("control-room asset lacks same-origin resource policy: " + route)
        if route == "/":
            csp = headers.get("Content-Security-Policy", "")
            for required_policy in (
                "default-src 'none'",
                "script-src 'self'",
                "connect-src 'self'",
                "frame-ancestors 'none'",
                "base-uri 'none'",
            ):
                if required_policy not in csp:
                    raise PreflightError("control-room root has an incomplete CSP")
        digest = hashlib.sha256(served).hexdigest()
        proof[route] = {
            "file": filename,
            "sha256": digest,
            "bytes": len(served),
            "http_status": status,
        }

    html = (web_root / "index.html").read_bytes().lower()
    module = (web_root / "evidence-control-room.mjs").read_bytes().lower()
    if b"<script>" in html or b'type="module"' not in html:
        raise PreflightError("control-room HTML contains inline JavaScript or lacks the module entrypoint")
    for forbidden in (b"localstorage", b"sessionstorage", b"document.cookie", b"innerhtml"):
        if forbidden in module:
            raise PreflightError("control-room module violates a browser secret/rendering constraint")
    if b"credentials: " + b'"omit"' not in module:
        raise PreflightError("control-room module does not omit browser credentials")
    if b"http://" in module or b"https://" in module:
        raise PreflightError("control-room module contains an external network URL")
    css = (web_root / "evidence-control-room.css").read_bytes().lower()
    if b"url(http://" in css or b"url(https://" in css:
        raise PreflightError("control-room stylesheet contains an external asset URL")
    return proof


def main() -> int:
    artifacts = Path(os.environ.get("ECR_ARTIFACTS", "/artifacts"))
    artifacts.mkdir(parents=True, exist_ok=True)
    attempt_id = str(uuid.uuid4())
    run_kind = os.environ.get("ECR_RUN_KIND", "preflight").strip().lower()
    run_index = os.environ.get("ECR_RUN_INDEX", "1").strip()
    if run_kind not in {"preflight", "acceptance"} or not run_index.isdigit():
        raise PreflightError("invalid isolated run label")
    prefix = ("acceptance-run-" + run_index) if run_kind == "acceptance" else "preflight"
    receipt_schema = (
        "ola.evidence-control-room.acceptance-run/v1"
        if run_kind == "acceptance"
        else "ola.evidence-control-room.preflight/v1"
    )
    artifact_path = artifacts / (prefix + "-" + attempt_id + ".json")
    baseline_path = artifacts / (prefix + "-baseline-" + attempt_id + ".json")
    started_at = utc_now()
    receipt: dict = {
        "schema": receipt_schema,
        "status": "BLOCKED",
        "run_kind": run_kind,
        "run_index": int(run_index),
        "attempt_id": attempt_id,
        "started_at": started_at,
        "completed_at": None,
        "environment": "ISOLATED_LOCAL_TEST_ONLY",
        "external_actions": "NOT_AUTHORIZED",
        "human_gate_note": "Human Gate remains REVIEW/BLOCK; this preflight cannot approve promotion.",
        "requested_tools": REQUESTED_TOOLS,
        "run_id": None,
        "checks": {},
        "evidence_records": [],
    }
    api_key = None
    try:
        health = read_json(BASE_URL + "/health")
        readiness = read_json(BASE_URL + "/readyz")
        if health.get("status") != "ok":
            raise PreflightError("isolated OLA health check did not pass")
        if readiness.get("core_status") != "READY":
            raise PreflightError("isolated OLA CORE is not READY")
        if readiness.get("system_acceptance") != "NOT_VERIFIED":
            raise PreflightError("unexpected whole-system acceptance state")
        receipt["source_commit"] = readiness.get("source_commit")
        receipt["panel_assets"] = verify_ui_assets()
        baseline = {
            "schema": "ola.evidence-control-room.baseline/v1",
            "observed_at": utc_now(),
            "environment": "ISOLATED_LOCAL_TEST_ONLY",
            "health": health,
            "readiness": readiness,
            "ollama": wait_for_ollama(),
            "requested_capabilities": REQUESTED_TOOLS,
            "external_actions": "NOT_AUTHORIZED",
        "human_gate_note": "Human Gate remains REVIEW/BLOCK; this preflight cannot approve promotion.",
        }
        baseline_path.write_text(json.dumps(baseline, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

        tenant_id, api_key = create_ephemeral_identity()
        receipt["tenant_id"] = tenant_id
        body = post_json(
            BASE_URL + "/nina-run",
            {"task": TASK, "requested_tools": REQUESTED_TOOLS},
            api_key,
        )
        receipt["ui_run_response"] = {
            "task": TASK,
            **{
                key: body.get(key)
                for key in (
                    "run_id", "task_text", "status", "nina", "igor",
                    "provenance", "replay_verification", "policy", "human_gate",
                    "status_fields", "decision_report",
                )
                if key in body
            },
        }
        nina = body.get("nina") or {}
        igor = body.get("igor") or {}
        provenance = body.get("provenance") or {}
        replay = body.get("replay_verification") or {}
        decision = body.get("decision_report") or {}
        human_gate = body.get("human_gate") or {}
        receipt["run_id"] = body.get("run_id")
        receipt["runtime_summary"] = {
            "status": body.get("status"),
            "nina": {key: nina.get(key) for key in ("status", "decision", "reason", "error")},
            "igor": {key: igor.get(key) for key in ("status", "reason", "checks")},
            "provenance": {
                "status": provenance.get("status"),
                "provider": provenance.get("provider"),
                "model": provenance.get("model"),
                "invocation_type": provenance.get("invocation_type"),
                "llm_invocations": provenance.get("llm_invocations"),
                "response_id_count": len(provenance.get("response_ids") or []),
            },
            "replay": {key: replay.get(key) for key in ("status", "reason")},
            "human_gate": {key: human_gate.get(key) for key in ("status", "reason")},
            "status_fields": body.get("status_fields"),
            "decision_report": {
                "evidence_id_count": len(decision.get("evidence_ids") or []),
                "report_sha256": decision.get("report_sha256"),
            },
        }
        run_id = body.get("run_id")
        preliminary_ids = (body.get("decision_report") or {}).get("evidence_ids")
        if isinstance(run_id, str) and run_id and isinstance(preliminary_ids, list) and preliminary_ids:
            records, provenance_record = retrieve_run_evidence(
                preliminary_ids, tenant_id, run_id, api_key
            )
            receipt["evidence_records"] = records
            receipt["evidence_ids"] = preliminary_ids
            receipt["evidence_count"] = len(records)
            receipt["run_evidence_diagnostics"] = summarize_run_evidence(records)

        run_id, contract = validate_run_response(body)
        receipt["run_id"] = run_id
        receipt["checks"].update(contract["checks"])
        if not receipt["evidence_records"]:
            records, provenance_record = retrieve_run_evidence(
                contract["evidence_ids"], tenant_id, run_id, api_key
            )
            receipt["evidence_records"] = records
            receipt["evidence_ids"] = contract["evidence_ids"]
            receipt["evidence_count"] = len(records)
            receipt["run_evidence_diagnostics"] = summarize_run_evidence(records)
        else:
            provenance_record = next(
                (record for record in receipt["evidence_records"]
                 if record.get("record_type") == "provenance.runtime"),
                None,
            )
        result = (provenance_record.get("payload") or {}).get("result") if provenance_record else None
        if str(result).strip() != EXPECTED_RESULT:
            raise PreflightError("safe_expression result does not match the independently expected value")
        receipt["result"] = str(result)
        receipt["checks"]["evidence_retrieval"] = True
        receipt["checks"]["exact_run_binding"] = True
        receipt["checks"]["external_actions_not_authorized"] = True

        full_chain = load_full_tenant_chain(tenant_id)
        if not full_chain:
            raise PreflightError("isolated tenant ledger is empty")
        chain_ok, chain_reason = verify_chain(full_chain, os.environ)
        chain_receipt = {
            "status": "VERIFIED" if chain_ok else "BLOCK",
            "reason": chain_reason,
            "record_count": len(full_chain),
            "first_seq": full_chain[0]["seq"],
            "last_seq": full_chain[-1]["seq"],
            "tip_hash": full_chain[-1]["record_hash"],
            "tenant_id": tenant_id,
            "run_id": run_id,
            "source_commit": readiness.get("source_commit"),
        }
        receipt["independent_chain_verification"] = chain_receipt
        if not chain_ok:
            raise PreflightError("independent full-tenant IGOR chain verification failed")

        receipt["status"] = "PASS"
        receipt["completed_at"] = utc_now()
        serialized = json.dumps(receipt, ensure_ascii=False, sort_keys=True, indent=2)
        if api_key and api_key in serialized:
            raise PreflightError("secret-leak guard detected an API key in the proof payload")
        artifact_path.write_text(serialized + "\n", encoding="utf-8")
        print(json.dumps({
            "status": "PASS",
            "run_id": run_id,
            "result": receipt["result"],
            "provider": (body.get("provenance") or {}).get("provider"),
            "model": (body.get("provenance") or {}).get("model"),
            "llm_invocations": (body.get("provenance") or {}).get("llm_invocations"),
            "response_id_count": len((body.get("provenance") or {}).get("response_ids") or []),
            "nina": (body.get("nina") or {}).get("status"),
            "igor": (body.get("igor") or {}).get("status"),
            "replay": (body.get("replay_verification") or {}).get("status"),
            "human_gate": ((body.get("status_fields") or {}).get("HUMAN_GATE") or "REVIEW"),
            "execution_allowed": ((body.get("status_fields") or {}).get("EXECUTION_ALLOWED") or "REVIEW"),
            "external_actions": "NOT_AUTHORIZED",
            "evidence_count": len(records),
            "independent_chain": chain_receipt["status"],
            "artifact": artifact_path.name,
        }, sort_keys=True))
        return 0
    except Exception as exc:
        # Keep the error useful without serializing request headers or secrets.
        receipt["status"] = "BLOCKED"
        receipt["completed_at"] = utc_now()
        receipt["error_type"] = type(exc).__name__
        receipt["error"] = str(exc)[:500]
        serialized = json.dumps(receipt, ensure_ascii=False, sort_keys=True, indent=2)
        if api_key:
            serialized = serialized.replace(api_key, "[REDACTED]")
        artifact_path.write_text(serialized + "\n", encoding="utf-8")
        print(json.dumps({
            "status": "BLOCKED",
            "error_type": type(exc).__name__,
            "error": str(exc)[:300],
            "artifact": artifact_path.name,
        }, sort_keys=True))
        return 1
    finally:
        # Best-effort zeroing of the Python string reference before exit.
        api_key = None


if __name__ == "__main__":
    raise SystemExit(main())