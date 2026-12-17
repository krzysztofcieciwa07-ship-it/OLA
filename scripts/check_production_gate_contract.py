#!/usr/bin/env python3
"""Validate the G01-G19 release-gate contract, never issue production approval."""
import json
import os
import re
import sys
from pathlib import Path

GATES = [f"G{i:02d}" for i in range(1, 20)]
SHA = re.compile(r"^[0-9a-f]{40}$")
REQUIRED = {"gate_id", "candidate_sha", "environment", "owner", "reviewer", "status", "evidence_refs", "evidence_hashes", "tested_at", "expires_at", "exceptions", "approval_ref"}


def validate(data, expected_sha):
    errors = []
    if not isinstance(data, dict) or not isinstance(data.get("gates"), list):
        return ["manifest must contain a gates array"]
    seen = set()
    for entry in data["gates"]:
        if not isinstance(entry, dict):
            errors.append("gate entry is not an object")
            continue
        gate = entry.get("gate_id")
        if gate in seen:
            errors.append(f"duplicate gate {gate}")
        seen.add(gate)
        if gate not in GATES:
            errors.append(f"unknown gate {gate}")
        missing = REQUIRED - entry.keys()
        if missing:
            errors.append(f"{gate}: missing {sorted(missing)}")
        if entry.get("candidate_sha") != expected_sha:
            errors.append(f"{gate}: wrong source SHA")
        if entry.get("status") not in {"PASS", "FAIL", "BLOCKED", "NOT_APPLICABLE"}:
            errors.append(f"{gate}: invalid status")
        if entry.get("status") == "PASS":
            for field in ("owner", "reviewer", "environment", "tested_at", "expires_at", "approval_ref"):
                if not isinstance(entry.get(field), str) or not entry[field].strip():
                    errors.append(f"{gate}: PASS missing {field}")
            if not entry.get("evidence_refs") or not entry.get("evidence_hashes"):
                errors.append(f"{gate}: PASS missing evidence")
        if entry.get("status") == "NOT_APPLICABLE" and not entry.get("exceptions"):
            errors.append(f"{gate}: NOT_APPLICABLE requires justification")
    if set(GATES) != seen:
        errors.append(f"missing gates: {sorted(set(GATES) - seen)}")
    return errors


def main():
    sha = os.environ.get("TARGET_SOURCE_SHA", "")
    if not SHA.fullmatch(sha):
        raise SystemExit("TARGET_SOURCE_SHA must be a full lowercase 40-char commit SHA")
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("release-gates.json")
    if not path.is_file():
        print("GATE_CONTRACT=BLOCKED: no signed release-gates.json supplied")
        return 1
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, OSError) as exc:
        print(f"GATE_CONTRACT=FAIL: {exc}")
        return 1
    errors = validate(data, sha)
    statuses = {g.get("gate_id"): g.get("status") for g in data["gates"] if isinstance(g, dict)}
    report = {"candidate_sha": sha, "contract_valid": not errors, "gate_statuses": statuses, "errors": errors, "production_go": False}
    Path("gate-contract-report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if errors:
        print("GATE_CONTRACT=FAIL: " + "; ".join(errors))
        return 1
    if any(statuses.get(g) != "PASS" for g in GATES):
        print("GATE_CONTRACT=BLOCKED: not all gates PASS")
        return 1
    print("GATE_CONTRACT=STRUCTURALLY_COMPLETE; production approval requires independent verification")
    return 0


if __name__ == "__main__":
    sys.exit(main())
