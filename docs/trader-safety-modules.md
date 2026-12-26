# OLA trading safety modules — isolated candidate

This candidate adds two standalone safety modules. It does **not** contain or modify `bot_v8.py`, connect to an exchange, configure credentials, or enable live trading by itself.

## `ola_trader_bot.bot_lock`

Provides a POSIX advisory `fcntl.flock` single-process lock. Lock acquisition is non-blocking and fails closed. The lock file is intentionally retained after release. Linux and macOS are supported; native Windows is not supported by this implementation.

Set `OLA_BOT_LOCK_PATH` to a writable runtime path appropriate for the service user/container. The default `/var/run/ola_bot.lock` may require a writable mount or permission adjustment in a non-root container.

## `afe.execution_guard`

`guard_execution(action, ..., execution_target="LIVE")` wraps an operation and invokes it only after policy checks pass.

- `OLA_EXECUTION_MODE` defaults to `PAPER`.
- `PAPER` blocks a `LIVE` target.
- `HUMAN_APPROVAL` requires the two LIVE release settings and an externally supplied approval verifier bound to a non-empty `action_id`.
- `LIVE` requires both `OLA_LIVE_TRADING_ENABLED=true` and `OLA_LIVE_TRADING_LEGAL_REVIEW=APPROVED`.
- Unknown modes/targets, missing settings, or verifier errors fail closed.

The legal-review environment setting is an operator assertion, **not** independent proof that legal review occurred. The approval verifier is an integration seam: it must validate a fresh, single-use, order-scoped approval and trusted approver identity. A boolean supplied by an LLM/task payload is not an approval.

The caller must set `execution_target` from trusted execution-layer code, not from model/user input. `bot_v8.py` integration is deliberately not included in this change, so the guard is not yet enforcing any existing bot order path.

## Tests

Run from the repository root:

```bash
python -m pytest -q tests/test_ola_trader_bot_lock.py tests/test_trader_execution_guard.py
```
