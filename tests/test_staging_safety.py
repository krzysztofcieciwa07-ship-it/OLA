"""Negative operational tests: dirty build source and failing Docker teardown."""
import json
import pytest
import uuid
from types import SimpleNamespace

from scripts import staging_rehearsal as stage


def test_dirty_checkout_blocks_before_container_build(monkeypatch, capsys):
    sha = "a" * 40
    monkeypatch.setenv("OLA_RUNTIME_COMMIT", sha)
    monkeypatch.setenv("OLA_API_KEY_PEPPER", "0123456789abcdef0123456789abcdef")
    monkeypatch.setenv("OLA_AGENT_WORKER_CHANNEL_KEY", "c" * 64)
    commands = []

    def fake_run(*args, **kwargs):
        commands.append(args)
        if args[:3] == ("git", "rev-parse", "HEAD"):
            return sha
        if args[:2] == ("git", "status"):
            return " M app/main.py"
        if args[0] == "docker":
            raise RuntimeError("Docker reached with dirty source")
        return ""

    monkeypatch.setattr(stage, "run", fake_run)
    monkeypatch.setattr(stage.subprocess, "run", lambda *a, **kw: SimpleNamespace(returncode=0))
    assert stage.main() == 1
    assert not any(cmd[0] == "docker" for cmd in commands)
    assert "dirty" in capsys.readouterr().err.lower()


def test_teardown_failure_invalidates_receipt_and_return_code(monkeypatch, tmp_path):
    sha = "b" * 40
    monkeypatch.setenv("OLA_RUNTIME_COMMIT", sha)
    monkeypatch.setenv("OLA_API_KEY_PEPPER", "0123456789abcdef0123456789abcdef")
    monkeypatch.setenv("OLA_AGENT_WORKER_CHANNEL_KEY", "c" * 64)
    proof = tmp_path / "staging-proof.json"
    monkeypatch.setattr(stage, "PROOF", proof)
    monkeypatch.setattr(stage, "await_ready", lambda **kwargs: None)
    monkeypatch.setattr(stage.time, "sleep", lambda _: None)
    monkeypatch.setattr(stage, "verify_worker_container", lambda project: {
        "status": "VERIFIED",
        "container_user": "10001:10001",
        "read_only_rootfs": True,
        "capabilities_dropped": ["ALL"],
        "no_new_privileges": True,
        "worker_init_shim_disabled": True,
        "host_namespaces_not_explicitly_shared": True,
        "user_namespace_mode": "daemon_default",
        "cgroup_namespace_mode": "private",
        "device_access_absent": True,
        "protected_server_is_pid1": True,
        "memory_bytes": 384 * 1024 * 1024,
        "nano_cpus": 500_000_000,
        "pids_limit": 32,
        "network_internal": True,
        "worker_data_mount_count": 0,
        "worker_tmpfs_mount_count": 1,
        "worker_tmpfs_options_verified": True,
        "published_ports": False,
        "supervisor_only_credentials_absent": True,
        "parent_environment_access_denied": True,
        "profile": "ola-agent-worker-unprivileged-v1",
    })

    def fake_run(*args, **kwargs):
        if args[:3] == ("git", "rev-parse", "HEAD"):
            return sha
        if args[:2] == ("git", "status"):
            return ""
        if args[0] == "docker" and "image" in args and "inspect" in args:
            return sha
        if args[0] == "docker" and any(str(arg).endswith("verify_agent_runtime.py") for arg in args):
            return json.dumps({
                "status": "VERIFIED",
                "execution_boundary": "isolated_worker_container_v1",
                "evidence_count": 6,
                "worker_instance_id": str(uuid.uuid4()),
                "worker_instance_count": 1,
            })
        if args[0] == "docker" and any(str(arg).endswith("staging_verify.py") for arg in args):
            return json.dumps({
                "status": "VERIFIED", "tamper_blocked": True,
                "chain_root": "e" * 64,
            })
        if args[0] == "docker" and args[-2:] == ("python", "-"):
            return json.dumps({
                "snapshot_integrity_ok": True,
                "restored_chain_verified": True,
                "restored_records": 5,
                "restored_chain_root": "e" * 64,
            })
        return ""

    def fake_http(path, payload=None, key=None):
        if path == "/readyz":
            return 200, {"core_status": "READY", "system_acceptance": "NOT_VERIFIED"}
        if path == "/audit" and key is None:
            return 401, {}
        if path == "/audit" and key == "wrong-key":
            return 401, {}
        if path == "/nina-run":
            return 200, {
                "run_id": "isolated-worker-test-run",
                "nina": {"status": "VERIFIED"},
                "igor": {"status": "VERIFIED"},
                "provenance": {"status": "VERIFIED"},
                "replay_verification": {"status": "VERIFIED"},
                "human_gate": {"status": "BLOCK"},
                "status": "BLOCK",
            }
        return 200, {"status": "VERIFIED", "evidence_count": 5}

    monkeypatch.setattr(stage, "run", fake_run)
    monkeypatch.setattr(stage, "http", fake_http)
    monkeypatch.setattr(stage.subprocess, "run", lambda *a, **kw: SimpleNamespace(returncode=1))
    assert stage.main() == 1
    assert not proof.exists(), "failed teardown must not leave a PASS receipt"



def _install_worker_inspect_run(
    monkeypatch, project, host_overrides=None, daemon_security_options=None,
    active_tmpfs_mounts=None,
    uid_map_text="0 231072 65536\n",
    gid_map_text="0 231072 65536\n",
):
    network_name = project + "_agent-worker-internal"
    host = {
        "ReadonlyRootfs": True,
        "CapDrop": ["ALL"],
        "CapAdd": [],
        "SecurityOpt": ["no-new-privileges:true"],
        "Privileged": False,
        "PidMode": "",
        "IpcMode": "private",
        "UTSMode": "",
        "UsernsMode": "",
        "CgroupnsMode": "private",
        "Devices": [],
        "DeviceRequests": [],
        "DeviceCgroupRules": [],
        "Init": False,
        "PidsLimit": 32,
        "Memory": 384 * 1024 * 1024,
        "NanoCpus": 500_000_000,
        "NetworkMode": network_name,
        "Tmpfs": {"/tmp": "rw,nosuid,nodev,size=16m"},
        "Binds": [],
        "PortBindings": {},
    }
    host.update(host_overrides or {})
    daemon_security_options = (
        ["name=seccomp,profile=builtin", "name=userns"]
        if daemon_security_options is None else daemon_security_options
    )
    worker = {
        "State": {"Health": {"Status": "healthy"}},
        "Config": {
            "User": "10001:10001",
            "Entrypoint": None,
            "Cmd": ["uvicorn", "app.agent_worker:app", "--port", "8090"],
            "Env": [
                "OLA_AGENT_WORKER_CHANNEL_KEY=" + "a" * 64,
                "OLA_AGENT_WORKER_PROCESS=1",
            ],
        },
        "HostConfig": host,
        "NetworkSettings": {"Networks": {network_name: {}}},
        "Mounts": [{"Type": "tmpfs", "Destination": "/tmp"}],
    }
    supervisor = {
        "NetworkSettings": {
            "Networks": {
                "default": {},
                network_name: {},
            }
        }
    }
    if active_tmpfs_mounts is None:
        active_tmpfs_mounts = [{
            "target": "/tmp",
            "filesystem": "tmpfs",
            "options": ["rw", "nosuid", "nodev", "size=16384k", "inode64"],
        }]

    def fake_run(*args, **kwargs):
        if args[:2] == ("docker", "compose") and "ps" in args:
            service = args[-1]
            return {
                "ola-agent-worker": "worker-id",
                "ola": "ola-id",
                "ola-paid-order-worker": "paid-id",
            }[service]
        if args[:2] == ("docker", "inspect"):
            target = args[2]
            return json.dumps([worker if target == "worker-id" else supervisor])
        if args[:2] == ("docker", "network") and args[2] == "inspect":
            return json.dumps([{"Internal": True}])
        if args[:2] == ("docker", "info"):
            return json.dumps(daemon_security_options)
        if args[:2] == ("docker", "compose") and "exec" in args:
            command_text = "\n".join(str(arg) for arg in args)
            if "/proc/self/uid_map" in command_text and "/proc/self/gid_map" in command_text:
                return json.dumps({"uid_map": uid_map_text, "gid_map": gid_map_text})
            if "mountinfo" in command_text:
                return json.dumps(active_tmpfs_mounts)
            return ""
        raise AssertionError("unexpected Docker staging command: " + repr(args))

    monkeypatch.setattr(stage, "run", fake_run)


def test_worker_container_inspection_accepts_private_namespace_profile(monkeypatch):
    project = "worker-inspect-valid"
    _install_worker_inspect_run(monkeypatch, project)
    profile = stage.verify_worker_container(project)
    assert profile["status"] == "VERIFIED"
    assert profile["host_namespaces_not_explicitly_shared"] is True
    assert profile["user_namespace_mode"] == "daemon_default"
    assert profile["daemon_userns_remap_enabled"] is True
    assert profile["daemon_rootless_enabled"] is False
    assert profile["user_namespace_isolation_verified"] is True
    assert profile["user_namespace_effective_mapping_verified"] is True
    assert profile["worker_uid_10001_host_id"] == 241073
    assert profile["worker_gid_10001_host_id"] == 241073
    assert profile["cgroup_namespace_mode"] == "private"
    assert profile["device_access_absent"] is True



@pytest.mark.parametrize(
    ("daemon_security_options", "userns_remap", "rootless", "verified"),
    [
        (["name=seccomp,profile=builtin", "name=userns"], True, False, True),
        (["name=rootless", "name=seccomp,profile=builtin"], False, True, True),
    ],
)
def test_worker_container_inspection_reports_daemon_user_namespace_assurance(
    monkeypatch, daemon_security_options, userns_remap, rootless, verified
):
    project = "worker-inspect-userns"
    _install_worker_inspect_run(
        monkeypatch, project, daemon_security_options=daemon_security_options
    )
    profile = stage.verify_worker_container(project)
    assert profile["daemon_userns_remap_enabled"] is userns_remap
    assert profile["daemon_rootless_enabled"] is rootless
    assert profile["user_namespace_isolation_verified"] is verified
    assert profile["daemon_security_options"] == sorted(set(daemon_security_options))


def test_worker_container_inspection_fails_closed_without_daemon_userns(monkeypatch):
    project = "worker-inspect-no-userns"
    _install_worker_inspect_run(
        monkeypatch, project,
        daemon_security_options=["name=seccomp,profile=builtin", "name=cgroupns"],
    )
    with pytest.raises(RuntimeError, match="no verified userns-remap or rootless"):
        stage.verify_worker_container(project)


@pytest.mark.parametrize(
    ("uid_map_text", "gid_map_text", "message"),
    [
        ("0 0 4294967295\n", "0 231072 65536\n", "maps host root"),
        ("0 231072 1\n1 1 65535\n", "0 231072 65536\n",
         "UID 10001 is not remapped"),
        ("0 231072 65536\n", "0 231072 1\n1 1 65535\n",
         "GID 10001 is not remapped"),
    ],
)
def test_worker_container_inspection_rejects_identity_or_host_root_uid_maps(
    monkeypatch, uid_map_text, gid_map_text, message
):
    project = "worker-inspect-bad-id-map"
    _install_worker_inspect_run(
        monkeypatch, project, uid_map_text=uid_map_text, gid_map_text=gid_map_text
    )
    with pytest.raises(RuntimeError, match=message):
        stage.verify_worker_container(project)


@pytest.mark.parametrize(
    ("host_override", "message"),
    [
        ({"IpcMode": "container:another-worker"}, "IpcMode"),
        ({"PidMode": "container:another-worker"}, "PidMode"),
        ({"UTSMode": "host"}, "UTSMode"),
        ({"UsernsMode": "host"}, "UsernsMode"),
        ({"CgroupnsMode": ""}, "CgroupnsMode"),
        ({"CgroupnsMode": "host"}, "CgroupnsMode"),
        ({"Privileged": True}, "privileged mode"),
        ({"CapAdd": ["NET_ADMIN"]}, "must not add Linux capabilities"),
        ({"DeviceCgroupRules": ["c 1:3 rwm"]}, "device rules"),
        (
            {"Devices": [{
                "PathOnHost": "/dev/null",
                "PathInContainer": "/dev/null",
                "CgroupPermissions": "rwm",
            }]},
            "host devices or device rules",
        ),
        (
            {"DeviceRequests": [{
                "Driver": "test",
                "Count": 1,
                "Capabilities": [["test"]],
            }]},
            "host devices or device rules",
        ),
        ({"SecurityOpt": ["no-new-privileges:true", "seccomp=unconfined"]},
         "disable default syscall or MAC confinement"),
    ],
)
def test_worker_container_inspection_rejects_shared_namespaces_and_privilege_overrides(
    monkeypatch, host_override, message
):
    project = "worker-inspect-invalid"
    _install_worker_inspect_run(monkeypatch, project, host_override)
    with pytest.raises(RuntimeError, match=message):
        stage.verify_worker_container(project)


@pytest.mark.parametrize(
    ("active_mounts", "message"),
    [
        ([], "exactly one active /tmp tmpfs mount"),
        (
            [{
                "target": "/tmp",
                "filesystem": "ext4",
                "options": ["rw", "nosuid", "nodev", "size=16384k"],
            }],
            "worker /tmp mount is not tmpfs",
        ),
        (
            [{
                "target": "/tmp",
                "filesystem": "tmpfs",
                "options": ["rw", "size=16384k"],
            }],
            "worker /tmp tmpfs options do not match",
        ),
        (
            [{
                "target": "/tmp",
                "filesystem": "tmpfs",
                "options": ["rw", "nosuid", "nodev", "size=8m"],
            }],
            "worker /tmp tmpfs options do not match",
        ),
    ],
)
def test_worker_container_inspection_rejects_missing_or_unsafe_active_tmpfs(
    monkeypatch, active_mounts, message
):
    project = "worker-inspect-invalid-tmpfs"
    _install_worker_inspect_run(
        monkeypatch, project, active_tmpfs_mounts=active_mounts
    )
    with pytest.raises(RuntimeError, match=message):
        stage.verify_worker_container(project)
