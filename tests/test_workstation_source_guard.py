"""Regression checks for the source-pinned workstation installer.

These checks are intentionally static: PowerShell syntax and Docker runtime
still require independent Windows CI before an operational READY claim.
"""
from pathlib import Path
import re

SCRIPT = Path(__file__).resolve().parents[1] / "workstation" / "OLA-Workstation.ps1"


def test_workstation_script_is_single_and_source_pinned():
    text = SCRIPT.read_text(encoding="utf-8")
    assert text.count('Write-Gate "WORKSTATION" "READY"') == 1
    assert text.count("git verify-commit $SourceCommit") == 1
    assert text.count('docker build --build-arg "OLA_SOURCE_COMMIT=$SourceCommit" --tag $Image $RepoDir') == 1
    assert "^[0-9a-fA-F]{40}$" in text
    assert "OLA_SIGNER_FINGERPRINT" in text
    assert re.search(r'\$signatureStatus\s+-ne\s+"G"', text)
    assert "$signer -ine $ExpectedSigner" in text
    assert "git checkout --detach $SourceCommit" in text


def test_workstation_refuses_destructive_or_fixed_demo_secrets():
    text = SCRIPT.read_text(encoding="utf-8")
    assert "Remove-Item -Recurse" not in text
    assert '$rawKey = "ola-workstation-key"' not in text
    assert '127.0.0.1:${Port}:8000' in text
    assert '("ola-source-" + $RunToken)' in text
    assert '("workstation-evidence-" + $RunToken)' in text


def test_workstation_checks_external_command_outcomes():
    text = SCRIPT.read_text(encoding="utf-8")
    for label in ("GIT_CLONE", "GIT_FETCH", "GIT_CHECKOUT", "SOURCE_SIGNATURE",
                  "IMAGE_BUILD", "PYTEST", "APPEND_ONLY_TAMPER"):
        assert f'Write-Gate "{label}" "BLOCKED"' in text
    assert "API_KEY_PEPPER" in text


def test_workstation_runs_pytest_outside_the_hardened_runtime_image():
    text = SCRIPT.read_text(encoding="utf-8")
    dockerfile = (SCRIPT.parents[1] / "Dockerfile").read_text(encoding="utf-8")
    assert "/opt/venv/bin/python -m pip uninstall -y pytest" in dockerfile
    assert "python:3.12.16-slim" in text
    assert "docker run --rm --mount" in text
    assert "python -m pytest -q tests" in text
    assert "PYTHONPATH=. python -m pytest -q contract_tests" in text


def test_workstation_builds_image_with_the_pinned_source_and_checks_readyz():
    text = SCRIPT.read_text(encoding="utf-8")
    assert 'docker build --build-arg "OLA_SOURCE_COMMIT=$SourceCommit" --tag $Image $RepoDir' in text
    assert 'Invoke-RestMethod "http://127.0.0.1:$Port/readyz"' in text
    assert '$ready.source_commit -ne $SourceCommit' in text


def test_workstation_verifier_selects_the_actual_run_evidence_directory():
    verifier = (SCRIPT.parent / "verify.ps1").read_text(encoding="utf-8")
    assert 'Filter "workstation-evidence-*"' in verifier
    assert "param(" in verifier
    assert "EvidenceDir" in verifier


def test_workstation_readme_uses_the_real_script_path_and_states_its_scope():
    readme = (SCRIPT.parent / "README.md").read_text(encoding="utf-8")
    assert ".\\workstation\\OLA-Workstation.ps1" in readme
    assert ".OLA-Workstation.ps1" not in readme
    assert "does not create a desktop shortcut" in readme.lower()


def test_windows_verification_exe_releases_embedded_script_and_runs_without_elevation():
    workflow = (SCRIPT.parents[1] / ".github" / "workflows" / "ola-workstation-installer-v2.yml").read_text(encoding="utf-8")
    assert "OLA-Workstation-Verification-Kit.exe" in workflow
    assert "using (FileStream target = File.Create(scriptPath))" in workflow
    assert "UseShellExecute = false" in workflow
    assert 'Verb = "runas"' not in workflow
    assert 'psi.ArgumentList.Add("-File")' in workflow
    assert "Expected the wrapper to propagate fail-closed exit code 23" in workflow
