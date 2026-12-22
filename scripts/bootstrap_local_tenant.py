"""Create the one-time local desktop tenant/API key without logging the secret."""
import json
import os
import sys
import uuid
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from sqlalchemy import select

from app.api_key_hashing import api_key_fingerprint
from app.database import SessionLocal
from app.models import ApiKey, Tenant


def main() -> int:
    tenant_id = os.environ.get("OLA_BOOTSTRAP_TENANT_ID", "").strip()
    raw_key = os.environ.get("OLA_BOOTSTRAP_API_KEY", "")
    if not tenant_id or not raw_key:
        raise SystemExit("OLA_BOOTSTRAP_TENANT_ID and OLA_BOOTSTRAP_API_KEY are required")
    if len(raw_key) < 64:
        raise SystemExit("bootstrap API key is shorter than the minimum length")

    key_hash = api_key_fingerprint(raw_key)
    with SessionLocal() as db:
        tenant = db.get(Tenant, tenant_id)
        if tenant is None:
            tenant = Tenant(id=tenant_id, name="ola-desktop-local")
            db.add(tenant)
            db.flush()

        existing = db.scalar(select(ApiKey).where(ApiKey.key_hash == key_hash))
        if existing is not None and existing.tenant_id != tenant_id:
            raise RuntimeError("bootstrap API key is already bound to another tenant")
        api_key_created = existing is None
        if api_key_created:
            db.add(
                ApiKey(
                    id=str(uuid.uuid4()),
                    tenant_id=tenant_id,
                    key_hash=key_hash,
                    role="tenant",
                )
            )
        db.commit()

    print(json.dumps({"status": "VERIFIED"}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
