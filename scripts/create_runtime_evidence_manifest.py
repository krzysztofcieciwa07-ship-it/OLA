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
)
OPTIONAL_OPENAI_FILE = "agent-runtime-proof.json"


def build_manifest(directory: Path, *, commit: str, run_id: str, openai_available: bool) -> dict:
    directory = Path(directory)
    files: dict[str, str] = {}
    checks: dict[str, dict[str, str]] = {}
    missing_required: list[str] = []

    for name in REQUIRED_FILES:
        path = directory / name
        if path.is_file() and path.stat().st_size > 0:
            files[name] = hashlib.sha256(path.read_bytes()).hexdigest()
            checks[name] = {"status": "PRESENT"}
        else:
            missing_required.append(name)
            checks[name] = {"status": "MISSING_REQUIRED"}

    optional_path = directory / OPTIONAL_OPENAI_FILE
    if openai_available:
        if optional_path.is_file() and optional_path.stat().st_size > 0:
            files[OPTIONAL_OPENAI_FILE] = hashlib.sha256(optional_path.read_bytes()).hexdigest()
            checks[OPTIONAL_OPENAI_FILE] = {"status": "PRESENT"}
        else:
            missing_required.append(OPTIONAL_OPENAI_FILE)
            checks[OPTIONAL_OPENAI_FILE] = {"status": "MISSING_REQUIRED"}
    else:
        checks[OPTIONAL_OPENAI_FILE] = {"status": "SKIPPED_CREDENTIAL_UNAVAILABLE"}

    if missing_required:
        status = "INCOMPLETE"
    elif not openai_available:
        status = "COMPLETE_WITH_OPTIONAL_SKIPS"
    else:
        status = "COMPLETE"

    return {
        "schema_version": 1,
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
    output.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\\n", encoding="utf-8")
    print(json.dumps({"status": manifest["status"], "output": str(output), "missing_required": manifest["missing_required"]}, sort_keys=True))
    return 0 if manifest["status"] != "INCOMPLETE" else 1


if __name__ == "__main__":
    raise SystemExit(main())
