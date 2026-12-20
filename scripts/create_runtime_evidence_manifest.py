#!/usr/bin/env python3
"""Build a fail-closed manifest for the OLA runtime E2E evidence bundle."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

REQUIRED_FILES = (
    "docker-inspect.json",
    "docker-runtime.log",
    "business-invoice-proof.json",
    "provenance.txt",
    "capture-status.json",
)
OPTIONAL_OPENAI_FILE = "agent-runtime-proof.json"


def _read_regular_file(directory: Path, name: str) -> bytes | None:
    path = directory / name
    # Do not follow symlinks: evidence must be a regular file in this bundle.
    if path.is_symlink() or not path.is_file():
        return None
    data = path.read_bytes()
    return data if data.strip() else None


def _json_object(data: bytes | None) -> dict | None:
    if data is None:
        return None
    try:
        value = json.loads(data)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    return value if isinstance(value, dict) else None


def _validate_file(directory: Path, name: str, *, commit: str, run_id: str) -> tuple[bool, str]:
    data = _read_regular_file(directory, name)
    if data is None:
        return False, "MISSING_OR_EMPTY"

    if name == "docker-inspect.json":
        try:
            value = json.loads(data)
        except (UnicodeDecodeError, json.JSONDecodeError):
            return False, "INVALID_JSON"
        if not isinstance(value, list) or len(value) != 1 or not isinstance(value[0], dict):
            return False, "INVALID_INSPECT_SHAPE"
        container = value[0]
        labels = (container.get("Config") or {}).get("Labels") or {}
        state = container.get("State")
        if labels.get("org.opencontainers.image.revision") != commit:
            return False, "SOURCE_COMMIT_MISMATCH"
        if not isinstance(state, dict) or not state.get("Status"):
            return False, "MISSING_CONTAINER_STATE"
    elif name == "docker-runtime.log":
        try:
            log = data.decode("utf-8").strip()
        except UnicodeDecodeError:
            return False, "INVALID_UTF8"
        if not log or log.lower().startswith(("error:", "docker: error")):
            return False, "DOCKER_LOG_CAPTURE_ERROR"
    elif name == "business-invoice-proof.json":
        proof = _json_object(data)
        if proof is None:
            return False, "INVALID_JSON_OBJECT"
        if proof.get("status") != "VERIFIED":
            return False, "BUSINESS_PROOF_NOT_VERIFIED"
        if proof.get("execution_boundary") != "in_process":
            return False, "UNEXPECTED_EXECUTION_BOUNDARY"
        if proof.get("verifier_boundary") != "separate_process":
            return False, "INDEPENDENT_VERIFIER_NOT_CONFIRMED"
    elif name == "provenance.txt":
        try:
            fields = dict(
                line.split("=", 1) for line in data.decode("utf-8").splitlines() if "=" in line
            )
        except UnicodeDecodeError:
            return False, "INVALID_UTF8"
        if fields.get("commit") != commit or fields.get("run") != run_id:
            return False, "PROVENANCE_IDENTITY_MISMATCH"
    elif name == "capture-status.json":
        status = _json_object(data)
        if status is None:
            return False, "INVALID_JSON_OBJECT"
        if status.get("commit") != commit or str(status.get("run_id")) != str(run_id):
            return False, "CAPTURE_IDENTITY_MISMATCH"
        if status.get("docker_inspect") != "success" or status.get("docker_logs") != "success":
            return False, "DOCKER_CAPTURE_COMMAND_FAILED"

    return True, "VERIFIED"


def build_manifest(directory: Path, *, commit: str, run_id: str, openai_available: bool) -> dict:
    directory = Path(directory)
    files: dict[str, str] = {}
    checks: dict[str, dict[str, str]] = {}
    missing_required: list[str] = []

    for name in REQUIRED_FILES:
        data = _read_regular_file(directory, name)
        valid, reason = _validate_file(directory, name, commit=commit, run_id=run_id)
        if valid and data is not None:
            files[name] = hashlib.sha256(data).hexdigest()
            checks[name] = {"status": "VERIFIED", "reason": reason}
        else:
            missing_required.append(name)
            checks[name] = {"status": "INVALID_REQUIRED", "reason": reason}

    optional_data = _read_regular_file(directory, OPTIONAL_OPENAI_FILE)
    if openai_available:
        proof_lines = optional_data.decode("utf-8").splitlines() if optional_data else []
        try:
            final_proof = json.loads(proof_lines[-1]) if proof_lines else None
        except (UnicodeDecodeError, json.JSONDecodeError):
            final_proof = None
        valid = (
            isinstance(final_proof, dict)
            and final_proof.get("status") == "VERIFIED"
            and final_proof.get("commit") == commit
        )
        if valid and optional_data is not None:
            files[OPTIONAL_OPENAI_FILE] = hashlib.sha256(optional_data).hexdigest()
            checks[OPTIONAL_OPENAI_FILE] = {"status": "VERIFIED"}
        else:
            missing_required.append(OPTIONAL_OPENAI_FILE)
            checks[OPTIONAL_OPENAI_FILE] = {"status": "INVALID_REQUIRED", "reason": "INVALID_OR_UNBOUND_PROOF"}
    else:
        checks[OPTIONAL_OPENAI_FILE] = {"status": "SKIPPED_CREDENTIAL_UNAVAILABLE"}

    if missing_required:
        status = "INCOMPLETE"
    elif not openai_available:
        status = "COMPLETE_WITH_OPTIONAL_SKIPS"
    else:
        status = "COMPLETE"

    return {
        "schema_version": 2,
        "status": status,
        "commit": commit,
        "run_id": run_id,
        "checks": checks,
        "files": files,
        "missing_required": sorted(missing_required),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", default=".")
    parser.add_argument("--output", default="runtime-evidence-manifest.json")
    parser.add_argument("--commit", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--openai-available", choices=("true", "false"), required=True)
    args = parser.parse_args()

    manifest = build_manifest(
        Path(args.directory),
        commit=args.commit,
        run_id=args.run_id,
        openai_available=args.openai_available == "true",
    )
    output = Path(args.output)
    output.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"status": manifest["status"], "output": str(output), "missing_required": manifest["missing_required"]}, sort_keys=True))
    return 0 if manifest["status"] != "INCOMPLETE" else 1


if __name__ == "__main__":
    raise SystemExit(main())
