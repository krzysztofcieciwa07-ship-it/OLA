from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_container_build_pins_python_and_applies_expat_cve_fix():
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    patch = (ROOT / "docker/patches/cpython-3.13.18-expat-cve-2026-137992.patch").read_text(encoding="utf-8")
    regression = (ROOT / "scripts/verify_expat_cve_2026_137992.py").read_text(encoding="utf-8")

    assert "PYTHON_VERSION=3.13.18" in dockerfile
    assert "PYTHON_SHA256=abb0102e6d4ae027509bcb82327d9dd85515b44a3ba8ad538cfc5e9847029f68" in dockerfile
    assert "apply_cpython_expat_cve_2026_137992.sh" in dockerfile
    patcher = (ROOT / "scripts/apply_cpython_expat_cve_2026_137992.sh").read_text(encoding="utf-8")
    assert "CPYTHON_EXPAT_CVE_2026_137992_PATCH=APPLIED" in patcher
    assert "verify_expat_cve_2026_137992.py" in dockerfile
    assert "defineAttribute" in patch
    assert "if (value || isId)" in patch
    assert "storeAtts()" in regression


def test_final_release_gate_scans_the_exported_image_without_ignoring_findings():
    workflow = (ROOT / ".github/workflows/final-production-gate.yml").read_text(encoding="utf-8")

    assert "Trivy blocking scan of the exact exported release image archive" in workflow
    assert "input: ola-release-image.tar" in workflow
    assert "severity: CRITICAL,HIGH" in workflow
    assert 'exit-code: "1"' in workflow
    assert "ignore-unfixed: false" in workflow
    assert "version: v0.77.0" in workflow


def test_final_release_gate_generates_and_verifies_image_spdx_attestation():
    workflow = (ROOT / ".github/workflows/final-production-gate.yml").read_text(encoding="utf-8")

    assert "Generate SPDX SBOM from the exact release image" in workflow
    assert "format: spdx-json" in workflow
    assert "Attest release image SBOM" in workflow
    assert "sbom-path: ola-release-image.spdx.json" in workflow
    assert "--predicate-type https://spdx.dev/Document" in workflow
    assert '"trivy_release_image"' in workflow
