"""One-shot unprivileged execution child for a single fixed NINA role."""
import json
import os
import resource
import sys

from app.agent_worker_runtime import execute_role, canonical_json


def apply_limits():
    # The worker container is already unprivileged and network-isolated.
    # This child adds per-invocation CPU/address-space/file/core limits.
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CPU, (3, 4))
    resource.setrlimit(resource.RLIMIT_AS, (256 * 1024 * 1024, 256 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
    resource.setrlimit(resource.RLIMIT_NOFILE, (16, 16))
    os.umask(0o077)


def main():
    apply_limits()
    raw = sys.stdin.buffer.read(32769)
    if len(raw) > 32768:
        raise ValueError("worker input too large")
    request = json.loads(raw.decode("utf-8"))
    expected = {
        "role", "task", "previous_output", "prior_execution",
        "allowed_capabilities",
    }
    if not isinstance(request, dict) or set(request) != expected:
        raise ValueError("worker child input schema mismatch")
    result = execute_role(
        role=request["role"],
        task=request["task"],
        previous_output=request["previous_output"],
        prior_execution=request["prior_execution"],
        allowed_capabilities=request["allowed_capabilities"],
    )
    encoded = canonical_json({"status": "OK", "result": result}).encode("utf-8")
    if len(encoded) > 16384:
        raise ValueError("worker child output too large")
    sys.stdout.buffer.write(encoded)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        # Never echo task data, paths, or exception messages to worker logs.
        sys.stderr.write(type(exc).__name__ + "\n")
        raise SystemExit(2)
