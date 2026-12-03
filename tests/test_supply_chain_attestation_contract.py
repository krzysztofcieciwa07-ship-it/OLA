from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_supply_chain_independently_verifies_slsa_and_spdx_for_same_image():
    source = (ROOT / ".github" / "workflows" / "supply-chain-evidence.yml").read_text(
        encoding="utf-8"
    )

    assert "gh attestation verify ola-image.tar" in source
    assert "--predicate-type https://slsa.dev/provenance/v1" in source
    assert "--predicate-type https://spdx.dev/Document/v2.3" in source
    assert (
        '--signer-workflow "$GITHUB_REPOSITORY/.github/workflows/supply-chain-evidence.yml"'
        in source
    )
    assert "sbom-attestation-verification.json" in source
    assert "ATTESTATION_SUBJECT_MISMATCH" in source
    assert 'subject.get("name") == "ola-image.tar"' in source
    assert 'digest.get("sha256") == expected_sha' in source
    assert "SLSA_AND_SPDX_ATTESTATIONS=VERIFIED_FOR_SAME_IMAGE" in source


def test_supply_chain_scans_and_blocks_the_same_image_before_attestation():
    source = (ROOT / ".github" / "workflows" / "supply-chain-evidence.yml").read_text(
        encoding="utf-8"
    )

    scan = source.index("      - name: Trivy container report and blocking gate")
    save = source.index("      - name: Save immutable image subject")
    slsa = source.index("      - name: Generate SLSA provenance attestation")
    spdx = source.index("      - name: Generate SBOM attestation")
    verify = source.index("      - name: Independently verify SLSA provenance attestation")

    assert scan < save < slsa < spdx < verify
    assert "image-ref: ola-supply-chain:${{ github.event.pull_request.head.sha || github.sha }}" in source
    assert "docker save --output ola-image.tar ola-supply-chain:" in source
