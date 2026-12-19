"""Production Human Gate boundary.

The current paid-order API-key role model is a technical separation-of-duties
control, not proof of distinct human principals. Keep approvals disabled until
the OIDC, authoritative membership, step-up MFA, Ed25519 signer and durable
single-use nonce flow is integrated end-to-end.
"""
from dataclasses import dataclass


HUMAN_GATE_V1_BLOCK_REASON = (
    "Human Gate v1 is not integrated: OIDC subject verification, authoritative "
    "tenant membership and role lookup, step-up MFA, Ed25519 KMS/HSM signing, "
    "and atomic one-use nonce consumption are absent from the paid-order "
    "approval path. API keys are technical credentials, not human identities. "
    "No execution approval or report release may be issued."
)


class HumanGateUnavailable(RuntimeError):
    """Raised when a real, cryptographically bound human approval is unavailable."""


@dataclass(frozen=True)
class ReviewDecision:
    approved: bool
    actor: str
    reason: str


@dataclass(frozen=True)
class GateResult:
    status: str
    reason: str


def require_human_gate_v1() -> None:
    """Fail closed until the complete stateful Human Gate v1 is wired and reviewed.

    Deliberately has no environment-variable override. A configuration flag
    must never turn API-key role checks into proof of a human identity.
    """
    raise HumanGateUnavailable(HUMAN_GATE_V1_BLOCK_REASON)


class HumanGate:
    @staticmethod
    def evaluate(candidate_status: str, decision: ReviewDecision) -> GateResult:
        if not isinstance(decision.actor, str) or not decision.actor.strip():
            return GateResult("BLOCK", "review actor is required")
        if not decision.approved:
            return GateResult("BLOCK", decision.reason or "review rejected")
        if candidate_status != "VERIFIED":
            return GateResult("BLOCK", f"cannot promote {candidate_status} to VERIFIED")
        # A caller-supplied actor string and boolean are not an authenticated,
        # tenant-bound human approval and must never promote a candidate.
        return GateResult("BLOCK", HUMAN_GATE_V1_BLOCK_REASON)
