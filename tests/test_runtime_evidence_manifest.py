import hashlib
from pathlib import Path

from scripts.create_runtime_evidence_manifest import build_manifest


def test_manifest_marks_openai_proof_skipped_when_credentials_unavailable(tmp_path: Path):
    required = ["docker-inspect.json", "docker-runtime.log", "business-invoice-proof.json", "provenance.txt"]
    for name in required:
        (tmp_path / name).write_text(f"evidence:{name}", encoding="utf-8")

    manifest = build_manifest(tmp_path, commit="abc123", run_id="42", openai_available=False)

    assert manifest["status"] == "COMPLETE_WITH_OPTIONAL_SKIPS"
    assert manifest["checks"]["agent-runtime-proof.json"]["status"] == "SKIPPED_CREDENTIAL_UNAVAILABLE"
    assert "agent-runtime-proof.json" not in manifest["files"]


def test_manifest_hashes_all_present_proofs_and_marks_complete(tmp_path: Path):
    names = ["docker-inspect.json", "docker-runtime.log", "business-invoice-proof.json", "provenance.txt", "agent-runtime-proof.json"]
    for name in names:
        (tmp_path / name).write_text(f"evidence:{name}", encoding="utf-8")

    manifest = build_manifest(tmp_path, commit="abc123", run_id="42", openai_available=True)

    assert manifest["status"] == "COMPLETE"
    assert manifest["checks"]["agent-runtime-proof.json"]["status"] == "PRESENT"
    expected = hashlib.sha256((tmp_path / "agent-runtime-proof.json").read_bytes()).hexdigest()
    assert manifest["files"]["agent-runtime-proof.json"] == expected


def test_manifest_fails_closed_when_required_evidence_is_missing(tmp_path: Path):
    (tmp_path / "docker-inspect.json").write_text("inspection", encoding="utf-8")

    manifest = build_manifest(tmp_path, commit="abc123", run_id="42", openai_available=False)

    assert manifest["status"] == "INCOMPLETE"
    assert "business-invoice-proof.json" in manifest["missing_required"]
    assert manifest["checks"]["agent-runtime-proof.json"]["status"] == "SKIPPED_CREDENTIAL_UNAVAILABLE"
