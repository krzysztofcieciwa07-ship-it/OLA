import hashlib
import json
from pathlib import Path

from scripts.create_runtime_evidence_manifest import build_manifest


COMMIT = "abc123"
RUN_ID = "42"


def write_valid_bundle(directory: Path, *, openai: bool = False) -> None:
    (directory / "docker-inspect.json").write_text(json.dumps([{
        "Id": "container-id",
        "Config": {"Labels": {"org.opencontainers.image.revision": COMMIT}},
        "State": {"Status": "running"},
    }]), encoding="utf-8")
    (directory / "docker-runtime.log").write_text("OLA runtime started\n", encoding="utf-8")
    (directory / "business-invoice-proof.json").write_text(json.dumps({
        "status": "VERIFIED",
        "execution_boundary": "in_process",
        "verifier_boundary": "separate_process",
    }), encoding="utf-8")
    (directory / "provenance.txt").write_text(f"commit={COMMIT}\nrun={RUN_ID}\n", encoding="utf-8")
    (directory / "capture-status.json").write_text(json.dumps({
        "commit": COMMIT, "run_id": RUN_ID,
        "docker_inspect": "success", "docker_logs": "success",
    }), encoding="utf-8")
    if openai:
        (directory / "agent-runtime-proof.json").write_text(
            json.dumps({"status": "VERIFIED", "commit": COMMIT}) + "\n", encoding="utf-8"
        )


def test_manifest_marks_openai_proof_skipped_when_credentials_unavailable(tmp_path: Path):
    write_valid_bundle(tmp_path)
    manifest = build_manifest(tmp_path, commit=COMMIT, run_id=RUN_ID, openai_available=False)
    assert manifest["status"] == "COMPLETE_WITH_OPTIONAL_SKIPS"
    assert manifest["checks"]["agent-runtime-proof.json"]["status"] == "SKIPPED_CREDENTIAL_UNAVAILABLE"
    assert "agent-runtime-proof.json" not in manifest["files"]


def test_manifest_hashes_semantically_valid_proofs_and_marks_complete(tmp_path: Path):
    write_valid_bundle(tmp_path, openai=True)
    manifest = build_manifest(tmp_path, commit=COMMIT, run_id=RUN_ID, openai_available=True)
    assert manifest["status"] == "COMPLETE"
    assert manifest["checks"]["agent-runtime-proof.json"]["status"] == "VERIFIED"
    expected = hashlib.sha256((tmp_path / "agent-runtime-proof.json").read_bytes()).hexdigest()
    assert manifest["files"]["agent-runtime-proof.json"] == expected
    assert manifest["checks"]["docker-inspect.json"]["status"] == "VERIFIED"


def test_manifest_fails_closed_when_required_evidence_is_missing(tmp_path: Path):
    write_valid_bundle(tmp_path)
    (tmp_path / "business-invoice-proof.json").unlink()
    manifest = build_manifest(tmp_path, commit=COMMIT, run_id=RUN_ID, openai_available=False)
    assert manifest["status"] == "INCOMPLETE"
    assert "business-invoice-proof.json" in manifest["missing_required"]


def test_manifest_rejects_nonempty_docker_error_text(tmp_path: Path):
    write_valid_bundle(tmp_path)
    (tmp_path / "docker-inspect.json").write_text("Error: no such object", encoding="utf-8")
    manifest = build_manifest(tmp_path, commit=COMMIT, run_id=RUN_ID, openai_available=False)
    assert manifest["status"] == "INCOMPLETE"
    assert manifest["checks"]["docker-inspect.json"]["reason"] == "INVALID_JSON"


def test_manifest_rejects_source_commit_mismatch(tmp_path: Path):
    write_valid_bundle(tmp_path)
    (tmp_path / "docker-inspect.json").write_text(json.dumps([{
        "Id": "container-id",
        "Config": {"Labels": {"org.opencontainers.image.revision": "different"}},
        "State": {"Status": "running"},
    }]), encoding="utf-8")
    manifest = build_manifest(tmp_path, commit=COMMIT, run_id=RUN_ID, openai_available=False)
    assert manifest["status"] == "INCOMPLETE"
    assert manifest["checks"]["docker-inspect.json"]["reason"] == "SOURCE_COMMIT_MISMATCH"


def test_manifest_rejects_failed_capture_even_if_files_are_nonempty(tmp_path: Path):
    write_valid_bundle(tmp_path)
    (tmp_path / "capture-status.json").write_text(json.dumps({
        "commit": COMMIT, "run_id": RUN_ID,
        "docker_inspect": "failed", "docker_logs": "success",
    }), encoding="utf-8")
    manifest = build_manifest(tmp_path, commit=COMMIT, run_id=RUN_ID, openai_available=False)
    assert manifest["status"] == "INCOMPLETE"
    assert manifest["checks"]["capture-status.json"]["reason"] == "DOCKER_CAPTURE_COMMAND_FAILED"


def test_manifest_rejects_symlinked_evidence(tmp_path: Path):
    write_valid_bundle(tmp_path)
    target = tmp_path / "outside-proof.json"
    target.write_text(json.dumps({
        "status": "VERIFIED", "execution_boundary": "in_process",
        "verifier_boundary": "separate_process",
    }), encoding="utf-8")
    (tmp_path / "business-invoice-proof.json").unlink()
    (tmp_path / "business-invoice-proof.json").symlink_to(target)
    manifest = build_manifest(tmp_path, commit=COMMIT, run_id=RUN_ID, openai_available=False)
    assert manifest["status"] == "INCOMPLETE"
    assert manifest["checks"]["business-invoice-proof.json"]["reason"] == "MISSING_OR_EMPTY"


def test_manifest_rejects_provenance_identity_mismatch(tmp_path: Path):
    write_valid_bundle(tmp_path)
    (tmp_path / "provenance.txt").write_text("commit=other\nrun=42\n", encoding="utf-8")
    manifest = build_manifest(tmp_path, commit=COMMIT, run_id=RUN_ID, openai_available=False)
    assert manifest["status"] == "INCOMPLETE"
    assert manifest["checks"]["provenance.txt"]["reason"] == "PROVENANCE_IDENTITY_MISMATCH"


def test_manifest_rejects_provenance_with_literal_backslash_newlines(tmp_path: Path):
    write_valid_bundle(tmp_path)
    (tmp_path / "provenance.txt").write_text(
        f"commit={COMMIT}\\\\nrun={RUN_ID}\\\\n", encoding="utf-8"
    )
    manifest = build_manifest(tmp_path, commit=COMMIT, run_id=RUN_ID, openai_available=False)
    assert manifest["status"] == "INCOMPLETE"
    assert manifest["checks"]["provenance.txt"]["reason"] == "PROVENANCE_IDENTITY_MISMATCH"
