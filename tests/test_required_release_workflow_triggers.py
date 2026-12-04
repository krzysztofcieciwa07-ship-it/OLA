"""Required release-producing workflows must run on every main PR/push source SHA."""
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
PULL_REQUEST_TYPES = "types: [opened, synchronize, reopened, ready_for_review]"
EXACT_SOURCE = "${{ github.event.pull_request.head.sha || github.sha }}"


def event_block(path: str, event: str) -> str:
    lines = (ROOT / path).read_text(encoding="utf-8").splitlines()
    marker = f"  {event}:"
    start = lines.index(marker)
    end = len(lines)
    for index in range(start + 1, len(lines)):
        if re.match(r"^  [A-Za-z_][A-Za-z0-9_-]*:", lines[index]):
            end = index
            break
    return "\n".join(lines[start:end])


def test_evidence_v4_contract_runs_on_main_pr_synchronization():
    content = (ROOT / ".github/workflows/evidence-cryptography-v4.yml").read_text(encoding="utf-8")
    block = event_block(".github/workflows/evidence-cryptography-v4.yml", "pull_request")
    assert "branches: [main]" in block
    assert PULL_REQUEST_TYPES in block
    assert content.count("ref: " + EXACT_SOURCE) == 2


def test_revenue_surface_runs_on_main_pr_and_checks_exact_source_sha():
    content = (ROOT / ".github/workflows/revenue-surface.yml").read_text(encoding="utf-8")
    block = event_block(".github/workflows/revenue-surface.yml", "pull_request")
    assert "branches: [main]" in block
    assert PULL_REQUEST_TYPES in block
    assert "ref: " + EXACT_SOURCE in content
    assert 'test "$(git rev-parse HEAD)" = "$EXPECTED_SOURCE_SHA"' in content


def test_nina_real_runtime_provenance_runs_on_main_pr_exact_sha():
    content = (ROOT / ".github/workflows/nina-real-runtime-provenance.yml").read_text(encoding="utf-8")
    block = event_block(".github/workflows/nina-real-runtime-provenance.yml", "pull_request")
    assert "branches: [main]" in block
    assert PULL_REQUEST_TYPES in block
    assert "EXPECTED_COMMIT: ${{ github.event_name == 'pull_request' && github.event.pull_request.head.sha || github.sha }}" in content
    assert "ref: ${{ env.EXPECTED_COMMIT }}" in content
    assert 'test "$(git rev-parse HEAD)" = "${EXPECTED_COMMIT}"' in content


def test_final_production_gate_keeps_all_three_workflows_mandatory():
    content = (ROOT / ".github/workflows/final-production-gate.yml").read_text(encoding="utf-8")
    start = content.index("required_exact = [")
    end = content.index("with open(\"required-runs.json\"", start)
    required = content[start:end]
    for workflow in (
        "Evidence Cryptography V4 Contract",
        "Revenue Surface Gate",
        "Nina Real Runtime Provenance Gate (OpenAI optional)",
    ):
        assert f'"{workflow}"' in required