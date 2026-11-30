"""Fail-closed contract tests for the final production workflow.

These tests validate source identity and claim boundaries only. They do not
authorize deployment, production GO, or Human Gate approval.
"""
from pathlib import Path


WORKFLOW = (
    Path(__file__).resolve().parents[1]
    / ".github"
    / "workflows"
    / "final-production-gate.yml"
).read_text(encoding="utf-8")


def test_checkout_is_bound_to_resolved_source_sha():
    assert "ref: ${{ steps.target.outputs.sha }}" in WORKFLOW
    assert 'TARGET_SOURCE_SHA: ${{ steps.target.outputs.sha }}' in WORKFLOW
    assert 'checked_out="$(git rev-parse HEAD)"' in WORKFLOW
    assert 'if [ "$checked_out" != "$TARGET_SOURCE_SHA" ]; then' in WORKFLOW


def test_release_image_is_bound_to_exact_source_sha():
    assert '--build-arg OLA_SOURCE_COMMIT="$(git rev-parse HEAD)"' in WORKFLOW
    assert 'org.opencontainers.image.revision' in WORKFLOW
    assert 'test "$image_source" = "$TARGET_SOURCE_SHA"' in WORKFLOW
    assert 'body.get("source_commit") == os.environ["TARGET_SOURCE_SHA"]' in WORKFLOW


def test_premerge_never_attests_or_claims_production():
    for step in (
        "Attest source snapshot",
        "Attest release image archive",
        "Independently verify source and image attestations",
    ):
        marker = f"- name: {step}"
        start = WORKFLOW.index(marker)
        fragment = WORKFLOW[start : start + 300]
        assert "github.event_name == 'push'" in fragment
        assert "github.ref == 'refs/heads/main'" in fragment
    assert 'status="PREMERGE_CI_PASSED"' in WORKFLOW
    assert 'status="ATTESTED_PENDING_HUMAN"' in WORKFLOW
    assert 'status="VERIFIED"' not in WORKFLOW


def test_manual_dispatch_cannot_bypass_exact_source_contract():
    assert "workflow_dispatch:" in WORKFLOW
    assert "ref: ${{ steps.target.outputs.sha }}" in WORKFLOW
    assert "Enforce exact-source security checkout contract" in WORKFLOW
