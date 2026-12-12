#!/usr/bin/env python3
"""Ephemeral LOCAL Docker staging: actual HTTP, evidence, tamper and restart.

Never exposes a public listener; cleans only its uniquely named CI volume.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ROOT / "deploy/staging/compose.yaml"
PROOF = ROOT / "staging-proof.json"
URL = "http://127.0.0.1:18080"

SEED = """
import json, sqlite3, sys, uuid
from app.api_key_hashing import api_key_fingerprint
p=json.load(sys.stdin)
db=sqlite3.connect('/data/ola.db')
db.execute('INSERT INTO tenants(id,name) VALUES (?,?)',(p['tenant_id'],'synthetic-staging'))
db.execute('INSERT INTO api_keys(id,tenant_id,key_hash,role) VALUES (?,?,?,?)',
           (str(uuid.uuid4()),p['tenant_id'],api_key_fingerprint(p['key']),'tenant'))
db.commit()
db.close()
"""


def run(*args, input_text=None):
    p = subprocess.run(args, cwd=ROOT, text=True, input=input_text,
                       capture_output=True, check=False, timeout=900)
    if p.returncode:
        # Do not include command arguments or stdout/stderr: they could contain keys.
        raise RuntimeError("staging command failed (exit {})".format(p.returncode))
    return p.stdout.strip()


def http(path, payload=None, key=None):
    content = json.dumps(payload).encode() if payload is not None else None
    headers = {"Content-Type": "application/json"}
    if key:
        headers["X-API-Key"] = key
    request = urllib.request.Request(
        URL + path, data=content, headers=headers,
        method="POST" if content is not None else "GET",
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read())


def await_ready(expected_commit, timeout=110):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            code, body = http("/readyz")
            if (code == 200 and body.get("core_status") == "READY"
                    and body.get("system_acceptance") == "NOT_VERIFIED"
                    and body.get("source_commit") == expected_commit):
                return
        except (OSError, ValueError, TimeoutError):
            pass
        time.sleep(1)
    raise RuntimeError("local CORE readiness did not become healthy")


def inspect_docker_daemon_user_namespace():
    raw = run("docker", "info", "--format", "{{json .SecurityOptions}}")
    try:
        options = json.loads(raw)
    except (TypeError, ValueError) as exc:
        raise RuntimeError("Docker daemon security options could not be parsed") from exc
    if not isinstance(options, list) or not all(isinstance(item, str) for item in options):
        raise RuntimeError("Docker daemon security options have an invalid shape")

    option_tokens = {
        token.strip().lower()
        for option in options
        for token in option.split(",")
    }
    userns_remap = "name=userns" in option_tokens
    rootless = "name=rootless" in option_tokens
    return {
        "daemon_security_options": sorted(set(options)),
        "daemon_userns_remap_enabled": userns_remap,
        "daemon_rootless_enabled": rootless,
        "user_namespace_isolation_verified": userns_remap or rootless,
    }



def parse_proc_id_map(raw, label):
    """Parse Linux /proc/*/{uid,gid}_map into namespace/host extents."""
    if not isinstance(raw, str) or not raw.strip():
        raise RuntimeError(label + " is empty or not text")
    entries = []
    for line in raw.splitlines():
        fields = line.split()
        if len(fields) != 3:
            raise RuntimeError(label + " contains a malformed mapping row")
        try:
            namespace_start, host_start, length = (int(value, 10) for value in fields)
        except ValueError as exc:
            raise RuntimeError(label + " contains a non-integer mapping row") from exc
        if (min(namespace_start, host_start) < 0 or length <= 0
                or namespace_start + length > 2 ** 32
                or host_start + length > 2 ** 32):
            raise RuntimeError(label + " contains an out-of-range mapping row")
        for prior_namespace, prior_host, prior_length in entries:
            if (namespace_start < prior_namespace + prior_length
                    and prior_namespace < namespace_start + length):
                raise RuntimeError(label + " contains overlapping namespace IDs")
            if (host_start < prior_host + prior_length
                    and prior_host < host_start + length):
                raise RuntimeError(label + " contains overlapping host IDs")
        entries.append((namespace_start, host_start, length))
    if not entries:
        raise RuntimeError(label + " contains no mapping rows")
    return entries


def map_container_id_to_host(entries, namespace_id, label):
    matches = [
        host_start + (namespace_id - namespace_start)
        for namespace_start, host_start, length in entries
        if namespace_start <= namespace_id < namespace_start + length
    ]
    if len(matches) != 1:
        raise RuntimeError(label + " does not map the expected container ID")
    return matches[0]


def inspect_worker_user_namespace(compose, daemon_userns):
    """Verify daemon remapping and the effective maps of the running worker."""
    if daemon_userns.get("user_namespace_isolation_verified") is not True:
        raise RuntimeError("Docker daemon has no verified userns-remap or rootless mode")

    probe = r"""
import json
with open("/proc/self/uid_map", encoding="ascii") as stream:
    uid_map = stream.read()
with open("/proc/self/gid_map", encoding="ascii") as stream:
    gid_map = stream.read()
print(json.dumps({"uid_map": uid_map, "gid_map": gid_map}, sort_keys=True))
"""
    raw = run(*compose, "exec", "-T", "ola-agent-worker", "python", "-c", probe)
    try:
        payload = json.loads(raw)
    except (TypeError, ValueError) as exc:
        raise RuntimeError("worker UID/GID namespace maps could not be decoded") from exc
    if not isinstance(payload, dict):
        raise RuntimeError("worker UID/GID namespace maps have an invalid shape")

    uid_entries = parse_proc_id_map(payload.get("uid_map"), "worker uid_map")
    gid_entries = parse_proc_id_map(payload.get("gid_map"), "worker gid_map")
    host_root_uid = map_container_id_to_host(uid_entries, 0, "worker uid_map")
    host_root_gid = map_container_id_to_host(gid_entries, 0, "worker gid_map")
    worker_host_uid = map_container_id_to_host(uid_entries, 10001, "worker uid_map")
    worker_host_gid = map_container_id_to_host(gid_entries, 10001, "worker gid_map")

    if host_root_uid == 0 or any(start <= 0 < start + length
                                 for _, start, length in uid_entries):
        raise RuntimeError("worker uid_map still maps host root into the namespace")
    if host_root_gid == 0 or any(start <= 0 < start + length
                                 for _, start, length in gid_entries):
        raise RuntimeError("worker gid_map still maps host root into the namespace")
    if worker_host_uid in (0, 10001):
        raise RuntimeError("worker UID 10001 is not remapped away from the host identity")
    if worker_host_gid in (0, 10001):
        raise RuntimeError("worker GID 10001 is not remapped away from the host identity")

    return {
        "verified": True,
        "uid_map": [
            {"container_start": start, "host_start": host, "length": length}
            for start, host, length in uid_entries
        ],
        "gid_map": [
            {"container_start": start, "host_start": host, "length": length}
            for start, host, length in gid_entries
        ],
        "container_root_host_uid": host_root_uid,
        "container_root_host_gid": host_root_gid,
        "worker_uid_10001_host_id": worker_host_uid,
        "worker_gid_10001_host_id": worker_host_gid,
    }


def verify_worker_container(project):
    compose = ("docker", "compose", "-p", project, "-f", str(COMPOSE))
    worker_id = run(*compose, "ps", "-q", "ola-agent-worker")
    if not worker_id:
        raise RuntimeError("isolated worker container is missing")
    deadline = time.monotonic() + 90
    worker = None
    while time.monotonic() < deadline:
        worker = json.loads(run("docker", "inspect", worker_id))[0]
        if worker.get("State", {}).get("Health", {}).get("Status") == "healthy":
            break
        time.sleep(1)
    if worker is None or worker.get("State", {}).get("Health", {}).get("Status") != "healthy":
        raise RuntimeError("isolated worker did not become healthy")
    config = worker.get("Config", {})
    host = worker.get("HostConfig", {})
    network_name = project + "_agent-worker-internal"
    networks = worker.get("NetworkSettings", {}).get("Networks", {})
    network = json.loads(run("docker", "network", "inspect", network_name))[0]
    daemon_userns = inspect_docker_daemon_user_namespace()
    userns_mapping = inspect_worker_user_namespace(compose, daemon_userns)

    if config.get("User") != "10001:10001":
        raise RuntimeError("worker is not running as the dedicated non-root UID")
    if host.get("ReadonlyRootfs") is not True:
        raise RuntimeError("worker root filesystem is writable")
    if "ALL" not in (host.get("CapDrop") or []):
        raise RuntimeError("worker capabilities were not all dropped")
    if "no-new-privileges:true" not in (host.get("SecurityOpt") or []):
        raise RuntimeError("worker no-new-privileges is missing")
    if host.get("Privileged") is True:
        raise RuntimeError("worker must not run in privileged mode")
    allowed_namespace_modes = {
        "PidMode": {"", "private"},
        "IpcMode": {"", "private"},
        "UTSMode": {"", "private"},
        "UsernsMode": {"", "private"},
        "CgroupnsMode": {"private"},
    }
    for field, allowed_modes in allowed_namespace_modes.items():
        if (host.get(field) or "") not in allowed_modes:
            raise RuntimeError("worker has a shared or non-private " + field)
    if host.get("CapAdd"):
        raise RuntimeError("worker must not add Linux capabilities")
    if (host.get("Devices") or host.get("DeviceRequests")
            or host.get("DeviceCgroupRules")):
        raise RuntimeError("worker must not receive host devices or device rules")
    security_options = [str(option).lower() for option in (host.get("SecurityOpt") or [])]
    if any(option in {"seccomp=unconfined", "apparmor=unconfined", "label=disable"}
           for option in security_options):
        raise RuntimeError("worker must not disable default syscall or MAC confinement")
    if host.get("Init") is True:
        raise RuntimeError("worker init shim must be disabled so protected server is PID 1")
    if config.get("Entrypoint") not in (None, []):
        raise RuntimeError("worker image entrypoint must not wrap protected Uvicorn PID 1")
    if not (config.get("Cmd") and "app.agent_worker:app" in " ".join(config.get("Cmd", []))):
        raise RuntimeError("worker process command does not run the protected Uvicorn app")
    if host.get("PidsLimit") != 32 or host.get("Memory") != 384 * 1024 * 1024:
        raise RuntimeError("worker resource limits do not match the reviewed profile")
    if host.get("NanoCpus") != 500_000_000:
        raise RuntimeError("worker CPU limit does not match the reviewed profile")
    if host.get("NetworkMode") != network_name:
        raise RuntimeError("worker is not attached to the dedicated network")
    if set(networks) != {network_name} or network.get("Internal") is not True:
        raise RuntimeError("worker network is not internal-only")
    mounts = worker.get("Mounts") or []
    unexpected_mounts = [
        mount for mount in mounts
        if not (mount.get("Type") == "tmpfs" and mount.get("Destination") == "/tmp")
    ]
    tmpfs_config = host.get("Tmpfs") or {}
    if set(tmpfs_config) != {"/tmp"}:
        raise RuntimeError("worker must have exactly one bounded /tmp tmpfs")
    tmpfs_options = tmpfs_config.get("/tmp", "")
    if not all(option in tmpfs_options.split(",")
               for option in ("rw", "nosuid", "nodev", "size=16m")):
        raise RuntimeError("worker /tmp tmpfs options do not match the reviewed profile")

    # Confirm the effective mount from the worker's own mount namespace.
    # HostConfig.Tmpfs proves the requested configuration; mountinfo proves
    # that the protected process is actually running with that mount active.
    active_tmpfs_probe = r"""
import json
matches = []
with open("/proc/self/mountinfo", encoding="utf-8") as stream:
    for line in stream:
        fields = line.split()
        if len(fields) < 10 or fields[4] != "/tmp":
            continue
        try:
            separator = fields.index("-")
        except ValueError:
            continue
        if separator + 3 >= len(fields):
            continue
        options = set(fields[5].split(","))
        options.update(fields[separator + 3].split(","))
        matches.append({
            "target": fields[4],
            "filesystem": fields[separator + 1],
            "options": sorted(options),
        })
print(json.dumps(matches, sort_keys=True))
"""
    active_mounts_raw = run(
        *compose, "exec", "-T", "ola-agent-worker",
        "python", "-c", active_tmpfs_probe,
    )
    try:
        active_tmpfs_mounts = json.loads(active_mounts_raw)
    except (TypeError, ValueError) as exc:
        raise RuntimeError("worker active /tmp mount information could not be parsed") from exc
    if not isinstance(active_tmpfs_mounts, list) or len(active_tmpfs_mounts) != 1:
        raise RuntimeError("worker must have exactly one active /tmp tmpfs mount")
    active_tmpfs = active_tmpfs_mounts[0]
    if (not isinstance(active_tmpfs, dict)
            or active_tmpfs.get("target") != "/tmp"
            or active_tmpfs.get("filesystem") != "tmpfs"):
        raise RuntimeError("worker /tmp mount is not tmpfs")
    active_options = active_tmpfs.get("options")
    if (not isinstance(active_options, list)
            or any(not isinstance(option, str) for option in active_options)):
        raise RuntimeError("worker active /tmp mount options are invalid")
    active_option_set = set(active_options)
    size_values = [
        option[5:] for option in active_options if option.startswith("size=")
    ]
    size_bytes = None
    if len(size_values) == 1:
        size_match = re.fullmatch(r"([0-9]+)([kmgt]?)", size_values[0], re.IGNORECASE)
        if size_match:
            multipliers = {
                "": 1,
                "k": 1024,
                "m": 1024 ** 2,
                "g": 1024 ** 3,
                "t": 1024 ** 4,
            }
            size_bytes = int(size_match.group(1)) * multipliers[size_match.group(2).lower()]
    if (not {"rw", "nosuid", "nodev"}.issubset(active_option_set)
            or size_bytes != 16 * 1024 * 1024):
        raise RuntimeError("worker /tmp tmpfs options do not match the reviewed profile")
    if unexpected_mounts or host.get("Binds"):
        raise RuntimeError("worker must not have data or host mounts")
    if host.get("PortBindings") not in (None, {}):
        raise RuntimeError("worker must not publish host ports")
    if worker.get("State", {}).get("Health", {}).get("Status") != "healthy":
        raise RuntimeError("worker container health is not healthy")

    env_names = {
        item.split("=", 1)[0] for item in config.get("Env", [])
        if isinstance(item, str) and "=" in item
    }
    forbidden = {
        "OPENAI_API_KEY", "OLA_API_KEY_PEPPER",
        "OLA_EVIDENCE_V4_KEYRING_JSON", "STRIPE_SECRET_KEY",
        "DATABASE_URL", "DOCKER_HOST",
    }
    if env_names & forbidden:
        raise RuntimeError("worker received a supervisor-only credential or endpoint")

    # Execute a fresh process with the same container UID and prove it
    # cannot open the environment of the protected Uvicorn PID 1.
    proc_probe = """
import errno, os, sys
try:
    fd = os.open("/proc/1/environ", os.O_RDONLY)
except OSError as exc:
    if exc.errno in (errno.EACCES, errno.EPERM):
        sys.exit(0)
    raise
else:
    os.close(fd)
    sys.exit(1)
"""
    run(*compose, "exec", "-T", "ola-agent-worker", "python", "-c", proc_probe)

    for service in ("ola", "ola-paid-order-worker"):
        service_id = run(*compose, "ps", "-q", service)
        if not service_id:
            raise RuntimeError("trusted supervisor service is missing")
        inspected = json.loads(run("docker", "inspect", service_id))[0]
        service_networks = inspected.get("NetworkSettings", {}).get("Networks", {})
        if network_name not in service_networks:
            raise RuntimeError("trusted supervisor is not connected to the worker network")

    return {
        "status": "VERIFIED",
        "container_user": config.get("User"),
        "read_only_rootfs": host.get("ReadonlyRootfs"),
        "capabilities_dropped": sorted(host.get("CapDrop") or []),
        "no_new_privileges": "no-new-privileges:true" in (host.get("SecurityOpt") or []),
        "memory_bytes": host.get("Memory"),
        "nano_cpus": host.get("NanoCpus"),
        "pids_limit": host.get("PidsLimit"),
        "worker_init_shim_disabled": host.get("Init") is not True,
        "host_namespaces_not_explicitly_shared": (
            host.get("NetworkMode") == network_name
            and all((host.get(field) or "") in allowed_modes
                    for field, allowed_modes in allowed_namespace_modes.items())
        ),
        "user_namespace_mode": host.get("UsernsMode") or "daemon_default",
        "cgroup_namespace_mode": host.get("CgroupnsMode") or "daemon_default",
        "cgroup_namespace_isolation_verified": host.get("CgroupnsMode") == "private",
        **daemon_userns,
        "user_namespace_effective_mapping_verified": userns_mapping["verified"],
        "worker_uid_map": userns_mapping["uid_map"],
        "worker_gid_map": userns_mapping["gid_map"],
        "container_root_host_uid": userns_mapping["container_root_host_uid"],
        "container_root_host_gid": userns_mapping["container_root_host_gid"],
        "worker_uid_10001_host_id": userns_mapping["worker_uid_10001_host_id"],
        "worker_gid_10001_host_id": userns_mapping["worker_gid_10001_host_id"],
        "device_access_absent": (
            not host.get("Devices") and not host.get("DeviceRequests")
            and not host.get("DeviceCgroupRules")
        ),
        "protected_server_is_pid1": host.get("Init") is not True
            and "app.agent_worker:app" in " ".join(config.get("Cmd", [])),
        "network_internal": network.get("Internal"),
        "worker_data_mount_count": len(unexpected_mounts),
        "worker_tmpfs_mount_count": len(active_tmpfs_mounts),
        "worker_tmpfs_options_verified": True,
        "published_ports": bool(host.get("PortBindings")),
        "supervisor_only_credentials_absent": True,
        "parent_environment_access_denied": True,
        "profile": "ola-agent-worker-unprivileged-v1",
    }


BACKUP_RESTORE = r"""
import json, os, sqlite3, sys, tempfile
from pathlib import Path
sys.path.insert(0, "/app/scripts")
from staging_verify import verify_chain

tenant = os.environ["STAGING_TENANT_ID"]
with tempfile.TemporaryDirectory(prefix="ola-staging-backup-") as directory:
    snapshot_path = str(Path(directory) / "snapshot.sqlite3")
    restored_path = str(Path(directory) / "restored.sqlite3")
    source = sqlite3.connect("/data/ola.db")
    snapshot = sqlite3.connect(snapshot_path)
    try:
        source.backup(snapshot)
    finally:
        source.close()
        snapshot.close()
    snapshot = sqlite3.connect(snapshot_path)
    restored = sqlite3.connect(":memory:")
    try:
        snapshot.backup(restored)
        integrity = restored.execute("PRAGMA integrity_check").fetchone()[0]
        count = restored.execute(
            "SELECT COUNT(*) FROM evidence_records WHERE tenant_id=?", (tenant,)
        ).fetchone()[0]
        recovered = sqlite3.connect(restored_path)
        restored.backup(recovered)
        recovered.close()
    finally:
        snapshot.close()
        restored.close()
    verified = verify_chain(restored_path, tenant, expected_count=5)
    if integrity != "ok" or count != 5 or verified.get("status") != "VERIFIED":
        raise RuntimeError("independent SQLite restore verification failed")
print(json.dumps({
    "snapshot_integrity_ok": True,
    "restored_chain_verified": True,
    "restored_records": 5,
    "restored_chain_root": verified["chain_root"],
}, sort_keys=True))
"""


def main():
    commit = os.getenv("OLA_RUNTIME_COMMIT", "")
    pepper = os.getenv("OLA_API_KEY_PEPPER", "")
    worker_key = os.getenv("OLA_AGENT_WORKER_CHANNEL_KEY", "")
    if (not re.fullmatch("[0-9a-f]{40}", commit)
            or len(pepper.encode()) < 32
            or not re.fullmatch(r"[0-9a-f]{64}", worker_key)):
        print(json.dumps({"status": "BLOCKED", "reason": "missing input configuration"}),
              file=sys.stderr)
        return 2
    project = "ola-stage-" + commit[:9] + "-" + str(os.getpid())
    dc = ("docker", "compose", "-p", project, "-f", str(COMPOSE))
    tenant_id = str(uuid.uuid4())
    api_key = secrets.token_urlsafe(36)
    checks = []
    started = time.monotonic()
    proof = None
    error = None
    PROOF.unlink(missing_ok=True)

    try:
        if run("git", "rev-parse", "HEAD") != commit:
            raise RuntimeError("source checkout does not match expected commit")
        dirty = run(
            "git", "status", "--porcelain", "--untracked-files=all", "--",
            "Dockerfile", ".dockerignore", "requirements.txt", "app", "scripts",
            "tests", "web", "deploy/staging",
        )
        if dirty:
            raise RuntimeError("dirty build inputs cannot be attested")
        checks.append("exact_source_commit")
        run(*dc, "config", "--quiet")
        checks.append("compose_config")
        run(*dc, "up", "-d", "--build")
        image = "ola-staging:" + commit
        image_revision = run(
            "docker", "image", "inspect", "--format",
            '{{ index .Config.Labels "org.opencontainers.image.revision" }}', image,
        )
        if image_revision != commit:
            raise RuntimeError("staging image revision label does not match source SHA")
        checks.append("image_revision_matches")
        worker_profile = verify_worker_container(project)
        checks.append("worker_container_hardening")
        await_ready(expected_commit=commit)
        checks.append("core_readyz_source_bound")
        run(*dc, "exec", "-T", "ola", "python", "-c", SEED,
            input_text=json.dumps({"tenant_id": tenant_id, "key": api_key}))
        if http("/audit", {"task": "synthetic staging"})[0] != 401:
            raise RuntimeError("unauthenticated request was not rejected")
        if http("/audit", {"task": "synthetic staging"}, key="wrong-key")[0] != 401:
            raise RuntimeError("invalid API key was not rejected")
        checks.append("auth_fail_closed_401")
        code, response = http(
            "/audit", {"task": "synthetic fault and recovery",
                       "scenario": "fault_then_recovery"}, key=api_key,
        )
        if (code != 200 or response.get("status") != "VERIFIED"
                or response.get("evidence_count") != 5):
            raise RuntimeError("synthetic HTTP audit did not emit five evidence records")
        checks.append("audit_http_200")

        # A separate synthetic tenant exercises the full six-agent NINA path
        # through the isolated worker. The existing five-record audit tenant
        # remains unchanged for its backup/restore assertions.
        agent_tenant_id = str(uuid.uuid4())
        agent_api_key = secrets.token_urlsafe(36)
        run(*dc, "exec", "-T", "ola", "python", "-c", SEED,
            input_text=json.dumps({"tenant_id": agent_tenant_id, "key": agent_api_key}))
        agent_task = "Calculate 17 * 23 and return the exact verified result 391."
        nina_code, nina_result = http(
            "/nina-run",
            {"task": agent_task, "requested_tools": ["safe_expression"]},
            key=agent_api_key,
        )
        if nina_code != 200:
            raise RuntimeError("isolated six-agent NINA request failed")
        if (nina_result.get("nina", {}).get("status") != "VERIFIED"
                or nina_result.get("igor", {}).get("status") != "VERIFIED"
                or nina_result.get("provenance", {}).get("status") != "VERIFIED"
                or nina_result.get("replay_verification", {}).get("status") != "VERIFIED"
                or nina_result.get("human_gate", {}).get("status") == "VERIFIED"
                or nina_result.get("status") == "VERIFIED"):
            raise RuntimeError("isolated NINA/IGOR/replay or Human Gate boundary failed")
        agent_proof = json.loads(run(
            *dc, "exec", "-T", "ola", "python", "scripts/verify_agent_runtime.py",
            "--tenant-id", agent_tenant_id, "--run-id", nina_result["run_id"],
            "--expected-commit", commit, "--expected-task", agent_task,
            "--expected-result", "391", "--db-path", "/data/ola.db",
        ))
        if (agent_proof.get("status") != "VERIFIED"
                or agent_proof.get("execution_boundary") != "isolated_worker_container_v1"
                or agent_proof.get("evidence_count") != 6):
            raise RuntimeError("independent isolated-worker agent verifier failed")
        checks.extend([
            "six_agent_nina_worker_runtime",
            "isolated_worker_capability_allowlist",
            "independent_worker_provenance_verifier",
            "human_gate_remains_blocked",
        ])

        verifier = (*dc, "exec", "-T", "ola", "python",
                    "scripts/staging_verify.py", "--tenant-id", tenant_id,
                    "--expected-count", "5")
        before = json.loads(run(*verifier, "--tamper-check"))
        if before.get("status") != "VERIFIED" or not before.get("tamper_blocked"):
            raise RuntimeError("negative append-only test was not verified")
        checks.extend(["independent_v2_chain", "tamper_rejected"])
        run(*dc, "restart", "ola")
        await_ready(expected_commit=commit)
        after = json.loads(run(*verifier))
        if after.get("chain_root") != before.get("chain_root"):
            raise RuntimeError("V2 chain root changed across container restart")
        checks.append("restart_persists_evidence")
        backup = json.loads(run(
            *dc, "exec", "-T", "-e", "STAGING_TENANT_ID=" + tenant_id,
            "ola", "python", "-", input_text=BACKUP_RESTORE,
        ))
        if (backup.get("snapshot_integrity_ok") is not True
                or backup.get("restored_chain_verified") is not True
                or backup.get("restored_records") != 5
                or backup.get("restored_chain_root") != after.get("chain_root")):
            raise RuntimeError("SQLite backup/restore did not reproduce the verified chain")
        checks.append("sqlite_backup_restore_verified")
        for _ in range(12):
            status, body = http("/readyz")
            if (status != 200 or body.get("core_status") != "READY"
                    or body.get("source_commit") != commit):
                raise RuntimeError("source-bound readyz not stable for 12-second observation")
            time.sleep(1)
        checks.append("health_stable_12s")
        proof = {
            "schema": "ola.local-staging-rehearsal.v1",
            "status": "PASS",
            "environment": "LOCAL_CI_ONLY",
            "publicly_deployed": False,
            "system_acceptance": "NOT_VERIFIED",
            "commit": commit,
            "image_revision": image_revision,
            "source_identity_verified": True,
            "worker_container": worker_profile,
            "isolated_agent_run": {
                "run_id": nina_result["run_id"],
                "tenant_id": agent_tenant_id,
                "execution_boundary": agent_proof["execution_boundary"],
                "agent_evidence_count": agent_proof["evidence_count"],
                "worker_instance_id": agent_proof["worker_instance_id"],
                "worker_instance_count": agent_proof["worker_instance_count"],
                "nina": nina_result["nina"]["status"],
                "igor": nina_result["igor"]["status"],
                "replay": nina_result["replay_verification"]["status"],
                "human_gate": nina_result["human_gate"]["status"],
            },
            "evidence_records": 5,
            "tenant_id": tenant_id,
            "chain_root": after["chain_root"],
            "checks": checks,
            "backup_restore": backup,
            "duration_seconds": round(time.monotonic() - started, 2),
        }
        # Only finalize a PASS receipt AFTER Docker teardown has succeeded.
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as exc:
        error = str(exc)
    finally:
        try:
            cleanup = subprocess.run(
                (*dc, "down", "--volumes", "--remove-orphans"), cwd=ROOT,
                capture_output=True, text=True, check=False, timeout=120,
            )
            if cleanup.returncode != 0:
                error = "Docker cleanup failed; resources may remain active"
        except (OSError, subprocess.TimeoutExpired):
            error = "Docker cleanup could not be verified"
    if error is not None:
        PROOF.unlink(missing_ok=True)
        print(json.dumps({"status": "BLOCKED", "error": error, "checks": checks}),
              file=sys.stderr)
        return 1
    if proof is None:
        print(json.dumps({"status": "BLOCKED", "error": "missing proof"}), file=sys.stderr)
        return 1
    PROOF.write_text(json.dumps(proof, indent=2, sort_keys=True) + "\n")
    print(json.dumps({
        "status": "PASS", "checks": len(checks), "proof": PROOF.name,
        "proof_sha256": hashlib.sha256(PROOF.read_bytes()).hexdigest(),
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
