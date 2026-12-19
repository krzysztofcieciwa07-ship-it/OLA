"""Cryptographically bound PostgreSQL tenant transaction context.

The GUC values written here are NOT a security boundary by themselves. They
become authoritative only when PostgreSQL RLS policies call the matching
SECURITY DEFINER verifier installed by the tenant-isolation migration.
"""
import hashlib
import hmac
import os
import re
from contextlib import contextmanager
from contextvars import ContextVar, Token

from sqlalchemy import text


_KEY_ID = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_SIGNATURE = re.compile(r"^[0-9a-f]{64}$")
_MAX_IDENTITY_BYTES = 512
_DOMAIN = "OLA-POSTGRES-TENANT-CONTEXT-V1"

_CURRENT_TENANT_ID = ContextVar("ola_current_tenant_id", default=None)


def set_current_tenant(tenant_id):
    """Set the authenticated tenant for the current execution context."""
    if tenant_id is not None and (
        not isinstance(tenant_id, str) or not tenant_id or len(tenant_id.encode("utf-8")) > _MAX_IDENTITY_BYTES
    ):
        raise ValueError("tenant_id must be None or a non-empty bounded string")
    return _CURRENT_TENANT_ID.set(tenant_id)


def reset_current_tenant(token: Token):
    """Restore the prior tenant context at a request/task boundary."""
    _CURRENT_TENANT_ID.reset(token)


def current_tenant_id():
    """Return the tenant bound to this execution context, if any."""
    return _CURRENT_TENANT_ID.get()


@contextmanager
def tenant_context_scope(tenant_id):
    """Temporarily bind a trusted tenant and always restore the prior context."""
    token = set_current_tenant(tenant_id)
    try:
        yield
    finally:
        reset_current_tenant(token)


def _validated_material(*, tenant_id, transaction_id, session_user, key_id, secret):
    if not isinstance(tenant_id, str) or not tenant_id or len(tenant_id.encode("utf-8")) > _MAX_IDENTITY_BYTES:
        raise ValueError("tenant_id must be a non-empty bounded string")
    if isinstance(transaction_id, bool) or not isinstance(transaction_id, int) or transaction_id <= 0:
        raise ValueError("transaction_id must be a positive integer")
    if not isinstance(session_user, str) or not session_user or len(session_user.encode("utf-8")) > _MAX_IDENTITY_BYTES:
        raise ValueError("session_user must be a non-empty bounded string")
    if not isinstance(key_id, str) or not _KEY_ID.fullmatch(key_id):
        raise ValueError("key_id has an invalid format")
    if isinstance(secret, str):
        secret = secret.encode("utf-8")
    if not isinstance(secret, bytes) or len(secret) < 32:
        raise ValueError("tenant context secret must contain at least 32 bytes")
    # Length-prefix each UTF-8 field so the PostgreSQL verifier can build
    # identical unambiguous material without relying on JSON serialization.
    fields = (key_id, tenant_id, str(transaction_id), session_user)
    payload = _DOMAIN.encode("ascii") + b"\n" + b"".join(
        str(len(value.encode("utf-8"))).encode("ascii")
        + b":"
        + value.encode("utf-8")
        for value in fields
    )
    return payload, secret


def sign_tenant_context(*, tenant_id, transaction_id, session_user, key_id, secret):
    """Return a SHA-256 HMAC bound to tenant, transaction, DB login and key id."""
    payload, secret = _validated_material(
        tenant_id=tenant_id,
        transaction_id=transaction_id,
        session_user=session_user,
        key_id=key_id,
        secret=secret,
    )
    return hmac.new(secret, payload, hashlib.sha256).hexdigest()


def verify_tenant_context(*, tenant_id, transaction_id, session_user, key_id, secret, signature):
    """Verify signed context in constant time; malformed material fails closed."""
    if not isinstance(signature, str) or not _SIGNATURE.fullmatch(signature):
        return False
    try:
        expected = sign_tenant_context(
            tenant_id=tenant_id,
            transaction_id=transaction_id,
            session_user=session_user,
            key_id=key_id,
            secret=secret,
        )
    except (TypeError, ValueError, UnicodeError):
        return False
    return hmac.compare_digest(expected, signature)


def apply_tenant_context(db, tenant_id, *, environ=None):
    """Bind the authenticated tenant to the current PostgreSQL transaction.

    The caller MUST obtain tenant_id from a trusted credential/provider/worker
    resolver, never from request JSON. The database-side verifier must be
    installed before any RLS policy relies on these transaction-local GUCs.
    """
    env = os.environ if environ is None else environ
    secret = env.get("OLA_TENANT_CONTEXT_SECRET", "")
    key_id = env.get("OLA_TENANT_CONTEXT_KEY_ID", "")
    if db.get_bind().dialect.name != "postgresql":
        raise RuntimeError("signed tenant context is PostgreSQL-only")
    # Start/identify the transaction before signing. txid_current() is stable
    # for the transaction; session_user cannot be changed by SET ROLE.
    row = db.execute(text("SELECT txid_current(), session_user")).one()
    transaction_id, session_user = int(row[0]), str(row[1])
    signature = sign_tenant_context(
        tenant_id=tenant_id,
        transaction_id=transaction_id,
        session_user=session_user,
        key_id=key_id,
        secret=secret,
    )
    db.execute(
        text(
            "SELECT "
            "set_config('ola.tenant_id', :tenant_id, true), "
            "set_config('ola.tenant_txid', :transaction_id, true), "
            "set_config('ola.tenant_key_id', :key_id, true), "
            "set_config('ola.tenant_sig', :signature, true)"
        ),
        {
            "tenant_id": tenant_id,
            "transaction_id": str(transaction_id),
            "key_id": key_id,
            "signature": signature,
        },
    )
    return tenant_id
