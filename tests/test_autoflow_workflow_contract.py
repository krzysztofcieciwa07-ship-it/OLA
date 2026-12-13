from pathlib import Path
import textwrap


ROOT = Path(__file__).resolve().parents[1]


def workflow(name: str) -> str:
    return (ROOT / ".github" / "workflows" / name).read_text(encoding="utf-8")


def trigger_block(source: str, next_section: str) -> str:
    lines = source.splitlines()
    start = lines.index("on:")
    end = lines.index(f"{next_section}:")
    return chr(10).join(lines[start + 1:end])


def test_nina_ollama_workflow_is_reusable_not_a_second_pr_or_main_push_trigger():
    triggers = trigger_block(workflow("nina-igor-ollama.yml"), "permissions")

    assert "  workflow_call:" in triggers
    assert "  workflow_dispatch:" in triggers
    assert "  pull_request:" not in triggers
    push = triggers[triggers.index("  push:"):]
    assert "- feat/evidence-graph-v0.1" in push
    assert "- main" not in push


def test_12h_flow_is_the_single_full_flow_for_pr_and_main_push():
    triggers = trigger_block(workflow("ola-12h-autoflow.yml"), "concurrency")

    assert "  schedule:" in triggers
    assert "  workflow_dispatch:" in triggers
    assert "  pull_request:" in triggers
    assert "  push:" in triggers
    assert "paths:" not in triggers


def test_12h_concurrency_isolates_prs_from_main_evidence_runs():
    source = workflow("ola-12h-autoflow.yml")
    group = next(line for line in source.splitlines() if line.strip().startswith("group:"))

    assert "github.event.pull_request.number" in group
    assert "github.ref" in group
    assert "cancel-in-progress: false" in source


def test_final_gate_verifies_nested_nina_igor_and_aggregator_in_12h_run():
    source = workflow("final-production-gate.yml")
    start = source.index("required_exact = [")
    end = source.index("]", start)
    required = source[start:end]

    assert "OLA 12h Autonomous Evidence Flow" in required
    assert "NINA IGOR Ollama Full Flow" not in required
    assert 'autoflow_run = exact.get("OLA 12h Autonomous Evidence Flow")' in source
    assert "real_ollama_flow / nina-igor-ollama-full-flow" in source
    assert "real_ollama_flow / igor-independent-ollama / igor-ollama" in source
    assert '"OLA 12h Evidence Aggregator": "classify"' in source
    assert 'jobs_by_name.setdefault(job.get("name"), job)' in source


def test_final_gate_embedded_python_is_syntactically_valid():
    source = workflow("final-production-gate.yml")
    marker = "if python - <<'PY'"
    start = source.index(marker)
    newline = chr(10)
    body_start = source.index(newline, start) + 1
    body_end = source.index(newline + "          PY", body_start)
    body = source[body_start:body_end]
    compile(
        textwrap.dedent(body),
        "final-production-gate.yml::<embedded-python>",
        "exec",
    )



def test_evidence_cryptography_v5_contract_runs_on_every_pr_and_main_push():
    triggers = trigger_block(workflow("evidence-cryptography-v5.yml"), "permissions")

    assert "  pull_request:" in triggers
    assert "  push:" in triggers
    assert "    branches: [main]" in triggers
    assert "paths:" not in triggers


def test_evidence_cryptography_contract_runs_on_every_pr_and_main_push():
    triggers = trigger_block(workflow("evidence-cryptography-v4.yml"), "permissions")

    assert "  pull_request:" in triggers
    assert "  push:" in triggers
    assert "    branches: [main]" in triggers
    assert "paths:" not in triggers



def test_final_gate_verifies_sbom_with_explicit_spdx_predicate():
    source = workflow("final-production-gate.yml")

    assert "--predicate-type https://spdx.dev/Document/v2.3" in source
    assert "image-sbom-attestation-verification.json" in source
    assert 'image_sbom = statements("image-sbom-attestation-verification.json")' in source
    assert 'require(image_sbom, spdx, "RELEASE_IMAGE_SPDX_SBOM")' in source
    assert 'require(image, spdx, "RELEASE_IMAGE_SPDX_SBOM")' not in source


def test_postgres_contract_runs_for_every_pr_and_main_push():
    triggers = trigger_block(workflow("paid-order-postgres.yml"), "permissions")
    pull_request = triggers[triggers.index("  pull_request:"):triggers.index("  push:")]
    push = triggers[triggers.index("  push:"):]

    assert pull_request.strip() == "pull_request:"
    assert "branches: [main]" in push
    assert "paths:" not in triggers

def test_final_production_gate_wait_budget_covers_nested_12h_producers():
    source = workflow("final-production-gate.yml")

    assert "timeout-minutes: 120" in source
    assert "max_attempts=360" in source
    assert "sleep_seconds=15" in source
    assert "IGOR Independent Ollama Evidence Gate" in source
    assert "OLA 12h Evidence Aggregator" in source

def test_final_production_gate_wait_budget_covers_nested_queue_latency():
    source = workflow("final-production-gate.yml")
    final_job = source.split("  final-production:", 1)[1].split(
        "  release-attestation:", 1
    )[0]
    assert "timeout-minutes: 120" in final_job
    assert "max_attempts=360" in final_job
    assert "sleep_seconds=15" in final_job
    assert "max_attempts=120" not in final_job


def test_nina_ollama_reusable_job_has_bounded_runtime():
    source = workflow("nina-igor-ollama.yml")
    job = source.split("  nina-igor-ollama-full-flow:", 1)[1].split(
        "  igor-independent-ollama:", 1
    )[0]
    assert "timeout-minutes: 30" in job


def test_independent_igor_reusable_job_has_bounded_runtime():
    source = workflow("igor-independent-ollama-evidence.yml")
    job = source.split("  igor-ollama:", 1)[1].split(
        "    steps:", 1
    )[0]
    assert "timeout-minutes: 15" in job


def test_12h_aggregate_claim_is_narrow_and_carries_agent_limitations():
    source = workflow("ola-12h-autoflow.yml")
    assert '"schema": "ola-auto-evidence-v4"' in source
    assert 'status="RUNTIME_EVIDENCE_CHAIN_VERIFIED"' in source
    assert '"verified_evidence_chain":' in source
    assert '"production_acceptance": "NOT_ESTABLISHED"' in source
    assert '"agent_process_isolation": "NOT_ESTABLISHED"' in source
    assert '"capability_semantics": "NOT_ESTABLISHED"' in source
    assert '"model_generated_action_results": "NOT_ESTABLISHED"' in source
    assert 'result["production_acceptance"] == "NOT_ESTABLISHED"' in source
