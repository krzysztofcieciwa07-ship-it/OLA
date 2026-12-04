"""Fail-closed boundary for legacy API-key Human Gate routes.

Paid-order execution uses a separate signed OIDC/Ed25519 approval path and
revalidates it in the worker. This module deliberately continues to block
legacy API-key approval and report-review actions that do not carry that
cryptographic authorization.
"""

from dataclasses import dataclass


HUMAN_GATE_V1_BLOCK_REASON = (
    "Legacy API-key approval and report-review actions are disabled. Paid-order "
    "execution requires the separate signed OIDC/Ed25519 envelope, current "
    "tenant membership, source/policy/evidence binding and atomic one-use "
    "OIDC subject verification is not performed by this legacy route. "
    "PostgreSQL nonce claim. This legacy route does not validate that envelope. "
    "API keys are technical credentials, not human identities; caller-supplied "
    "actor/boolean fields are not human approvals. "
    "No legacy execution approval or customer report release may be issued."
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
    """Fail closed on legacy API-key approval/review routes.

    The externally signed OIDC paid-order path has its own verifier and worker
    boundary. This guard has no environment-variable override and must never
    be bypassed by configuration to turn an API key into human authorization.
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
