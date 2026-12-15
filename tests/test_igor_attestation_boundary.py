from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"


def _job_block(path: str, job_name: str) -> str:
    lines = (WORKFLOWS / path).read_text(encoding="utf-8").splitlines()
    marker = f"  {job_name}:"
    try:
        start = lines.index(marker)
    except ValueError as exc:
        raise AssertionError(f"workflow job {job_name!r} is missing in {path}") from exc
    end = len(lines)
    for index in range(start + 1, len(lines)):
        line = lines[index]
        if line.startswith("  ") and not line.startswith("    ") and line.rstrip().endswith(":"):
            end = index
            break
    return "\n".join(lines[start:end])


def test_independent_igor_verifies_and_uploads_without_requesting_oidc():
    block = _job_block("igor-independent-ollama-evidence.yml", "igor-ollama")
    assert "id-token: write" not in block
    assert "attestations: write" not in block
    assert "uses: actions/attest@" not in block
    assert "gh attestation verify" not in block
    assert "Upload IGOR Ollama evidence" in block
    assert "DEFERRED_TO_TRUSTED_MAIN_AUTOFLOW" in block


def test_reusable_workflow_callers_do_not_escalate_fork_pr_permissions():
    nina_call = _job_block("nina-igor-ollama.yml", "igor-independent-ollama")
    autoflow_call = _job_block("ola-12h-autoflow.yml", "real_ollama_flow")
    for block in (nina_call, autoflow_call):
        assert "id-token: write" not in block
        assert "attestations: write" not in block


def test_12h_oidc_attestation_is_separate_and_main_push_only():
    block = _job_block("ola-12h-autoflow.yml", "attest-aggregate-evidence")
    assert "if: github.event_name == 'push' && github.ref == 'refs/heads/main'" in block
    assert "id-token: write" in block
    assert "attestations: write" in block
    assert "OLA_SOURCE_SHA: ${{ github.event.pull_request.head.sha || github.sha }}" in block
    assert "OLA_SOURCE_SHA: ${{ env.OLA_SOURCE_SHA }}" not in block
    assert "uses: actions/attest-build-provenance@" in block
    assert "gh attestation verify" in block
    assert 'result["status"] == "RUNTIME_EVIDENCE_CHAIN_VERIFIED"' in block
    assert 'result["production_acceptance"] == "NOT_ESTABLISHED"' in block
    assert 'result["agent_process_isolation"] == "NOT_ESTABLISHED"' in block
    assert 'result["capability_semantics"] == "NOT_ESTABLISHED"' in block
    assert 'result["model_generated_action_results"] == "NOT_ESTABLISHED"' in block


def test_independent_igor_exports_exact_unestablished_scope():
    source = (WORKFLOWS / "igor-independent-ollama-evidence.yml").read_text(encoding="utf-8")
    assert '"semantic_correctness_of_registered_capabilities"' in source
    assert '"model_generated_action_results"' in source
    assert '"agent_process_isolation": "NOT_ESTABLISHED"' in source
    assert '"capability_semantics": "NOT_ESTABLISHED"' in source
    assert '"model_generated_action_results": "NOT_ESTABLISHED"' in source

def test_igor_scope_manifest_uses_valid_json_newline_terminator():
    source = (WORKFLOWS / "igor-independent-ollama-evidence.yml").read_text(
        encoding="utf-8"
    )
    assert 'json.dumps(scope, sort_keys=True) + "\\n"' in source
    assert 'json.dumps(scope, sort_keys=True) + "\\\\n"' not in source

