"""Fail-closed execution gate for PAPER / HUMAN_APPROVAL / LIVE modes.

This module is a *pre-execution wrapper*: the callable is invoked only after
all applicable controls pass. It does not configure exchange credentials,
select an exchange, or integrate itself into a bot's order-submission path.

LIVE execution requires both explicit operator settings:
- ``OLA_LIVE_TRADING_ENABLED=true``
- ``OLA_LIVE_TRADING_LEGAL_REVIEW=APPROVED``

The second setting is an operator assertion, not independent legal advice or
proof of a legal review. HUMAN_APPROVAL additionally requires a trusted
approval-verifier callback bound by the integrating application to the exact
order, account, actor, expiry, and nonce. A caller-provided boolean is never
accepted as approval.
"""

from __future__ import annotations

import logging
import os
from enum import Enum
from typing import Any, Callable, Mapping, TypeVar

logger = logging.getLogger("afe.execution_guard")
T = TypeVar("T")
ApprovalVerifier = Callable[[str], bool]


class ExecutionMode(str, Enum):
    PAPER = "PAPER"
    HUMAN_APPROVAL = "HUMAN_APPROVAL"
    LIVE = "LIVE"


class ExecutionTarget(str, Enum):
    PAPER = "PAPER"
    LIVE = "LIVE"


class ExecutionBlocked(RuntimeError):
    """Raised when policy does not authorize an execution side effect."""


def _enum_value(enum_type: type[Enum], value: str | Enum, field: str) -> Enum:
    try:
        if isinstance(value, enum_type):
            return value
        return enum_type(str(value).strip().upper())
    except (TypeError, ValueError) as exc:
        allowed = ", ".join(item.value for item in enum_type)
        raise ExecutionBlocked(f"Invalid {field}: {value!r}; expected one of {allowed}") from exc


def _live_release_flags_present(env: Mapping[str, str]) -> bool:
    enabled = env.get("OLA_LIVE_TRADING_ENABLED", "").strip().lower() == "true"
    legal_review = env.get("OLA_LIVE_TRADING_LEGAL_REVIEW", "").strip().upper() == "APPROVED"
    return enabled and legal_review


def guard_execution(
    action: Callable[..., T],
    *args: Any,
    execution_target: str | ExecutionTarget = ExecutionTarget.LIVE,
    execution_mode: str | ExecutionMode | None = None,
    action_id: str | None = None,
    approval_verifier: ApprovalVerifier | None = None,
    environ: Mapping[str, str] | None = None,
    **kwargs: Any,
) -> T:
    """Authorize then invoke an execution callable.

    ``execution_target`` must be supplied by trusted adapter code, never from
    untrusted task/model input. It defaults to LIVE so omissions fail closed.
    PAPER adapters can run in any known mode; LIVE actions require the explicit
    release settings, and HUMAN_APPROVAL also requires a trusted verifier.

    The verifier receives ``action_id`` and must independently validate a
    fresh, single-use, scoped approval. Missing/failed verifiers block execution.
    """
    if not callable(action):
        raise TypeError("action must be callable")

    env = os.environ if environ is None else environ
    raw_mode = env.get("OLA_EXECUTION_MODE", ExecutionMode.PAPER.value) if execution_mode is None else execution_mode
    mode = _enum_value(ExecutionMode, raw_mode, "execution mode")
    target = _enum_value(ExecutionTarget, execution_target, "execution target")

    if target is ExecutionTarget.PAPER:
        logger.info("Execution allowed: target=PAPER mode=%s action_id=%s", mode.value, action_id)
        return action(*args, **kwargs)

    if mode is ExecutionMode.PAPER:
        raise ExecutionBlocked("LIVE target blocked: execution mode is PAPER")

    if not _live_release_flags_present(env):
        raise ExecutionBlocked(
            "LIVE target blocked: set OLA_LIVE_TRADING_ENABLED=true and "
            "OLA_LIVE_TRADING_LEGAL_REVIEW=APPROVED only after the required review"
        )

    if mode is ExecutionMode.HUMAN_APPROVAL:
        if not action_id or not action_id.strip():
            raise ExecutionBlocked("HUMAN_APPROVAL requires a non-empty action_id")
        if approval_verifier is None:
            raise ExecutionBlocked("HUMAN_APPROVAL requires a trusted approval_verifier")
        try:
            approved = approval_verifier(action_id)
        except Exception as exc:
            logger.warning("Approval verification failed closed for action_id=%s", action_id)
            raise ExecutionBlocked("Approval verification failed; LIVE action blocked") from exc
        if approved is not True:
            raise ExecutionBlocked("No valid approval for this LIVE action")

    logger.warning("LIVE execution authorized by configured gates: mode=%s action_id=%s", mode.value, action_id)
    return action(*args, **kwargs)
