#!/usr/bin/env python3
"""Fail-closed acceptance of the existing NINA/Ollama/IGOR evidence flow.

This is a CI *technical* contract, never a production approval.
"""
import json
import re
import sys
from pathlib import Path

_SHA = re.compile(r"[0-9a-f]{40}\Z")
_REQUIRED = ("nina_status", "igor_status", "provenance_status", "replay_status", "policy_status")
_EXPECTED_FLOW = ["NINA", "REAL_OLLAMA_LLM", "IGOR", "PROVENANCE", "REPLAY", "HUMAN_GATE"]


def validate(proof, expected_sha):
    errors = []
    if not isinstance(expected_sha, str) or not _SHA.fullmatch(expected_sha):
        return ["invalid expected SHA"]
    if not isinstance(proof, dict):
        return ["proof is not an object"]
    if proof.get("commit") != expected_sha:
        errors.append("source SHA mismatch")
    if proof.get("flow") != _EXPECTED_FLOW:
        errors.append("flow mismatch")
    for field in _REQUIRED:
        if proof.get(field) != "VERIFIED":
            errors.append(f"{field} is not VERIFIED")
    if proof.get("provider") != "ollama" or proof.get("llm_invocations") != 6:
        errors.append("real Ollama invocation contract mismatch")
    if not isinstance(proof.get("run_id"), str) or not proof["run_id"].strip():
        errors.append("run identifier missing")
    if not isinstance(proof.get("tenant_id"), str) or not proof["tenant_id"].strip():
        errors.append("tenant identifier missing")
    fields = proof.get("status_fields")
    if not isinstance(fields, dict) or fields.get("HUMAN_GATE") != "REVIEW" or fields.get("EXECUTION_ALLOWED") != "REVIEW":
        errors.append("human authorization boundary mismatch")
    if proof.get("human_gate_status") != "BLOCK" or proof.get("status") != "REVIEW":
        errors.append("unsafe production authorization claim")
    return errors


def main():
    if len(sys.argv) != 3:
        print("Usage: check_one_flow_release_boundary.py PROOF_JSON EXPECTED_SHA", file=sys.stderr)
        return 2
    try:
        proof = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"BLOCKED: invalid proof: {exc}", file=sys.stderr)
        return 1
    errors = validate(proof, sys.argv[2])
    if errors:
        print("BLOCKED: " + "; ".join(errors), file=sys.stderr)
        return 1
    print("TECHNICAL_FLOW_CONTRACT=PASS; HUMAN_GATE=BLOCK; PRODUCTION_GO=BLOCKED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
