from app.human_gate import HumanGate, ReviewDecision


def test_caller_supplied_actor_string_and_boolean_do_not_prove_human_review():
    result = HumanGate.evaluate("VERIFIED", ReviewDecision(True, "reviewer-1", "reviewed"))
    assert result.status == "BLOCK"
    assert "API keys are technical credentials" in result.reason


def test_review_cannot_promote_unknown():
    result = HumanGate.evaluate("UNKNOWN", ReviewDecision(True, "reviewer-1", "reviewed"))
    assert result.status == "BLOCK"


def test_rejection_blocks():
    result = HumanGate.evaluate("VERIFIED", ReviewDecision(False, "reviewer-1", "rejected"))
    assert result.status == "BLOCK"
