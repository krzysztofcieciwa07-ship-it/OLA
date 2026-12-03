from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_container_build_pins_python_and_applies_expat_cve_fix():
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    regression = (ROOT / "scripts/verify_expat_cve_2026_137992.py").read_text(encoding="utf-8")
    patcher = (ROOT / "scripts/apply_cpython_expat_cve_2026_137992.sh").read_text(encoding="utf-8")

    assert "PYTHON_VERSION=3.13.18" in dockerfile
    assert "PYTHON_SHA256=abb0102e6d4ae027509bcb82327d9dd85515b44a3ba8ad538cfc5e9847029f68" in dockerfile
    assert "apply_cpython_expat_cve_2026_137992.sh" in dockerfile
    assert "CPYTHON_EXPAT_CVE_2026_137992_PATCH=APPLIED" in patcher
    assert "defineAttribute guard" in patcher
    assert "if (value || isId)" in patcher
    assert "verify_expat_cve_2026_137992.py" in dockerfile
    assert "storeAtts()" in regression


def test_final_release_gate_scans_the_exported_image_without_ignoring_findings():
    workflow = (ROOT / ".github/workflows/final-production-gate.yml").read_text(encoding="utf-8")

    assert "Trivy blocking scan of the exact exported release image archive" in workflow
    assert "input: ola-release-image.tar" in workflow
    assert "severity: CRITICAL,HIGH" in workflow
    assert 'exit-code: "1"' in workflow
    assert "ignore-unfixed: false" in workflow
    assert "version: v0.77.0" in workflow


def test_final_release_gate_scans_exact_image_then_generates_sbom():
    workflow = (ROOT / ".github/workflows/final-production-gate.yml").read_text(encoding="utf-8")

    assert workflow.index("Export release image") < workflow.index("Trivy blocking scan of the exact exported release image archive")
    assert workflow.index("Trivy blocking scan of the exact exported release image archive") < workflow.index("Generate SPDX SBOM from the exact release image")
    assert "input: ola-release-image.tar" in workflow
    assert "severity: CRITICAL,HIGH" in workflow
    assert "ignore-unfixed: false" in workflow
    assert 'exit-code: "1"' in workflow
    assert "format: spdx-json" in workflow
    assert "Attest release image SBOM" in workflow
    assert "sbom-path: ola-release-image.spdx.json" in workflow
    assert "--predicate-type https://spdx.dev/Document" in workflow


def test_final_manifest_records_each_gate_outcome_independently():
    workflow = (ROOT / ".github/workflows/final-production-gate.yml").read_text(encoding="utf-8")

    for outcome in (
        "steps.trivy_scan.outcome",
        "steps.sbom_generate.outcome",
        "steps.attest_source.outcome",
        "steps.attest_image.outcome",
        "steps.attest_sbom.outcome",
        "steps.verify_attestations.outcome",
        "steps.image_readiness.outcome",
    ):
        assert outcome in workflow
    assert "BLOCKED_SCAN_OR_CRITICAL_HIGH_FINDINGS" in workflow
    assert "CREATED_NOT_VERIFIED" in workflow
    assert "VERIFIED_FOR_PR_IMAGE" in workflow


def test_supply_chain_uses_the_same_current_trivy_and_blocks_unfixed_container_vulnerabilities():
    workflow = (ROOT / ".github/workflows/supply-chain-evidence.yml").read_text(encoding="utf-8")
    fs_start = workflow.index("Trivy filesystem and config report")
    container_start = workflow.index("Trivy container report and blocking gate")
    fs_block = workflow[fs_start:container_start]
    container_block = workflow[container_start:workflow.index("Generate SPDX SBOM", container_start)]

    assert "version: v0.77.0" in fs_block
    assert "version: v0.77.0" in container_block
    assert "severity: CRITICAL,HIGH" in container_block
    assert 'exit-code: "1"' in container_block
    assert "ignore-unfixed: false" in container_block
    assert "skip-setup-trivy: true" not in container_block
    assert "format: json" in container_block
    assert "output: trivy-container-results.json" in container_block
    assert "Verify the installed runtime package inventory" in workflow
    assert "trivy-container-results.json" in workflow
    assert "TRIVY_FINDING_COUNT=" in workflow


def test_python_build_stage_isolated_from_final_runtime_image():
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    stages = dockerfile.split("\nFROM ")
    assert len(stages) == 2
    builder_stage, runtime_stage = stages

    assert "AS python-build" in builder_stage
    assert "AS runtime" in runtime_stage
    assert "g++" in builder_stage
    assert "gnupg" in builder_stage
    assert "make" in builder_stage
    assert "python-runtime-libs.txt" in builder_stage
    assert "apk del --no-network .build-deps" in builder_stage

    assert "COPY --from=python-build /usr/local /usr/local" in runtime_stage
    assert "COPY --from=python-build /tmp/python-runtime-libs.txt" in runtime_stage
    assert "apk add --no-cache" in runtime_stage
    assert "g++" not in runtime_stage
    assert "gnupg" not in runtime_stage
    assert "make" not in runtime_stage
    assert "/usr/local/lib/python3.13/site-packages" not in runtime_stage.split("COPY requirements.txt")[0]
