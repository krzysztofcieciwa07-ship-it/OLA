"""The final gate's exact-source producer workflows must run on every main PR/push."""
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]


def _event_block(content: str, event: str) -> str:
    lines = content.splitlines()
    marker = f"  {event}:"
    try:
        start = lines.index(marker)
    except ValueError as exc:
        raise AssertionError(f"missing on.{event} trigger") from exc
    end = len(lines)
    for index in range(start + 1, len(lines)):
        if re.match(r"^  [A-Za-z_][A-Za-z0-9_-]*:", lines[index]):
            end = index
            break
    return "\n".join(lines[start:end])


def _assert_main_event_without_path_filter(content: str, event: str) -> None:
    block = _event_block(content, event)
    assert re.search(r"(?m)^\s+branches:\s*\[main\]\s*$", block), block
    assert not re.search(r"(?m)^\s+paths(?:-ignore)?:", block), block


def test_paid_order_postgres_contract_runs_for_every_main_pr_and_push():
    content = (ROOT / ".github/workflows/paid-order-postgres.yml").read_text(encoding="utf-8")
    _assert_main_event_without_path_filter(content, "pull_request")
    _assert_main_event_without_path_filter(content, "push")


def test_staging_rehearsal_runs_for_every_main_pr_and_push():
    content = (ROOT / ".github/workflows/staging-rehearsal.yml").read_text(encoding="utf-8")
    _assert_main_event_without_path_filter(content, "pull_request")
    _assert_main_event_without_path_filter(content, "push")


def test_producer_workflows_use_the_same_exact_source_expression_for_checkout():
    postgres = (ROOT / ".github/workflows/paid-order-postgres.yml").read_text(encoding="utf-8")
    staging = (ROOT / ".github/workflows/staging-rehearsal.yml").read_text(encoding="utf-8")
    exact_source = "${{ github.event.pull_request.head.sha || github.sha }}"
    assert postgres.count(exact_source) >= 2
    assert staging.count(exact_source) >= 2
    assert 'run: test "$(git rev-parse HEAD)" = "${OLA_RUNTIME_COMMIT}"' in staging
