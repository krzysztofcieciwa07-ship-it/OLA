import pytest

from afe.execution_guard import ExecutionBlocked, guard_execution


def test_paper_mode_blocks_live_order_without_calling_action():
    calls = []
    with pytest.raises(ExecutionBlocked):
        guard_execution(
            lambda: calls.append("sent"),
            execution_mode="PAPER",
            execution_target="LIVE",
            environ={},
        )
    assert calls == []


def test_paper_mode_allows_only_paper_adapter():
    calls = []
    result = guard_execution(
        lambda value: calls.append(value) or "ok",
        "paper-order",
        execution_mode="PAPER",
        execution_target="PAPER",
        environ={},
    )
    assert result == "ok"
    assert calls == ["paper-order"]


def test_live_mode_requires_both_explicit_release_flags():
    calls = []
    with pytest.raises(ExecutionBlocked):
        guard_execution(
            lambda: calls.append("sent"),
            execution_mode="LIVE",
            execution_target="LIVE",
            environ={"OLA_LIVE_TRADING_ENABLED": "true"},
        )
    assert calls == []


def test_live_mode_requires_legal_review_and_explicit_enablement():
    calls = []
    env = {
        "OLA_LIVE_TRADING_ENABLED": "true",
        "OLA_LIVE_TRADING_LEGAL_REVIEW": "APPROVED",
    }
    result = guard_execution(
        lambda: calls.append("sent") or "order-id",
        execution_mode="LIVE",
        execution_target="LIVE",
        environ=env,
    )
    assert result == "order-id"
    assert calls == ["sent"]


def test_human_approval_mode_fails_closed_without_verifier():
    calls = []
    env = {
        "OLA_LIVE_TRADING_ENABLED": "true",
        "OLA_LIVE_TRADING_LEGAL_REVIEW": "APPROVED",
    }
    with pytest.raises(ExecutionBlocked):
        guard_execution(
            lambda: calls.append("sent"),
            execution_mode="HUMAN_APPROVAL",
            execution_target="LIVE",
            environ=env,
        )
    assert calls == []


def test_human_approval_mode_requires_positive_external_verifier():
    calls = []
    env = {
        "OLA_LIVE_TRADING_ENABLED": "true",
        "OLA_LIVE_TRADING_LEGAL_REVIEW": "APPROVED",
    }
    result = guard_execution(
        lambda: calls.append("sent") or "order-id",
        execution_mode="HUMAN_APPROVAL",
        execution_target="LIVE",
        action_id="order-123",
        approval_verifier=lambda action_id: action_id == "order-123",
        environ=env,
    )
    assert result == "order-id"
    assert calls == ["sent"]


def test_human_approval_verifier_exception_blocks_action():
    calls = []
    env = {
        "OLA_LIVE_TRADING_ENABLED": "true",
        "OLA_LIVE_TRADING_LEGAL_REVIEW": "APPROVED",
    }

    def broken_verifier(action_id):
        raise RuntimeError("approval service unavailable")

    with pytest.raises(ExecutionBlocked):
        guard_execution(
            lambda: calls.append("sent"),
            execution_mode="HUMAN_APPROVAL",
            execution_target="LIVE",
            action_id="order-123",
            approval_verifier=broken_verifier,
            environ=env,
        )
    assert calls == []


def test_human_approval_requires_action_id():
    env = {
        "OLA_LIVE_TRADING_ENABLED": "true",
        "OLA_LIVE_TRADING_LEGAL_REVIEW": "APPROVED",
    }
    with pytest.raises(ExecutionBlocked):
        guard_execution(
            lambda: None,
            execution_mode="HUMAN_APPROVAL",
            execution_target="LIVE",
            approval_verifier=lambda action_id: True,
            environ=env,
        )


def test_unknown_execution_mode_is_rejected():
    with pytest.raises(ExecutionBlocked):
        guard_execution(
            lambda: None,
            execution_mode="AUTO_MAGIC",
            execution_target="LIVE",
            environ={},
        )


def test_unknown_execution_target_is_rejected():
    with pytest.raises(ExecutionBlocked):
        guard_execution(
            lambda: None,
            execution_mode="PAPER",
            execution_target="AUTOMATIC",
            environ={},
        )


def test_default_mode_is_paper_and_default_target_is_live():
    calls = []
    with pytest.raises(ExecutionBlocked):
        guard_execution(lambda: calls.append("sent"), environ={})
    assert calls == []


def test_live_mode_cannot_skip_legal_review_flag():
    calls = []
    with pytest.raises(ExecutionBlocked):
        guard_execution(
            lambda: calls.append("sent"),
            execution_mode="LIVE",
            execution_target="LIVE",
            environ={"OLA_LIVE_TRADING_ENABLED": "true"},
        )
    assert calls == []
