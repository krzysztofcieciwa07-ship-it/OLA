from pathlib import Path


WORKFLOW = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "supply-chain-evidence.yml"


def _job_block(workflow_text: str, job_name: str) -> str:
    lines = workflow_text.splitlines()
    marker = f"  {job_name}:"
    try:
        start = lines.index(marker)
    except ValueError as exc:
        raise AssertionError(f"workflow job {job_name!r} is missing") from exc

    end = len(lines)
    for index in range(start + 1, len(lines)):
        line = lines[index]
        if line.startswith("  ") and not line.startswith("    ") and line.rstrip().endswith(":"):
            end = index
            break
    return "\n".join(lines[start:end])


def test_pr_supply_chain_scan_does_not_request_or_create_release_attestations():
    workflow_text = WORKFLOW.read_text(encoding="utf-8")
    security_job = _job_block(workflow_text, "security-image")

    assert "id-token: write" not in security_job
    assert "attestations: write" not in security_job
    assert "uses: actions/attest-build-provenance@" not in security_job
    assert "uses: actions/attest@" not in security_job
    assert "gh attestation verify" not in security_job


def test_pr_supply_chain_scan_records_release_attestation_as_not_performed():
    workflow_text = WORKFLOW.read_text(encoding="utf-8")
    security_job = _job_block(workflow_text, "security-image")

    assert '"status": "NOT_PERFORMED"' in security_job
    assert '"authority": ".github/workflows/final-production-gate.yml"' in security_job
    assert "SUPPLY_CHAIN_ATTESTATIONS=NOT_PERFORMED" in security_job
    assert "only after a " in security_job
    assert "successful push to canonical main." in security_job
