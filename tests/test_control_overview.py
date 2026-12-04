"""Read-only Control Overview contract: real sources only, fail-closed by default."""
from datetime import datetime

from fastapi.testclient import TestClient
from sqlalchemy import func, select

from app.database import SessionLocal
from app.main import app
from app.models import EvidenceRecord


def _get_overview(monkeypatch, *, preserve_build_info=False):
    if not preserve_build_info:
        monkeypatch.delenv("OLA_REQUIRE_BUILD_INFO", raising=False)
        monkeypatch.delenv("OLA_BUILD_INFO_PATH", raising=False)
    monkeypatch.setenv("OLA_RUNTIME_COMMIT", "a" * 40)
    control_key = "control-overview-test-owner-key-0123456789"
    monkeypatch.setenv("OLA_CONTROL_PLANE_API_KEY", control_key)
    return TestClient(app).get(
        "/control/v1/overview", headers={"X-OLA-Control-Key": control_key}
    )


def test_control_overview_returns_source_bound_observations(monkeypatch):
    response = _get_overview(monkeypatch)
    assert response.status_code == 200, response.text
    body = response.json()

    assert body["schema_version"] == "ola.control-overview/v1"
    assert body["overall_status"] == "BLOCKED"
    assert body["production_acceptance"] == "BLOCKED"
    assert body["partial"] is True
    assert isinstance(body["generated_at"], str)

    observations = body["source_observations"]
    by_id = {item["source_id"]: item for item in observations}
    expected = {
        "ola.api.liveness",
        "ola.api.core_readiness",
        "ola.build.source_commit",
        "ola.worker.paid_order",
        "github.release_gate",
        "database.tenant_isolation",
        "billing.real_payment_status",
        "ola.governance.owner_rbac",
        "ola.governance.human_gate",
        "ola.system.production_acceptance",
    }
    assert expected <= set(by_id)

    required = {
        "source_id", "source_type", "resource_id", "observed_at", "source_version",
        "status", "freshness", "evidence_ref", "last_error", "expires_at",
    }
    for observation in observations:
        assert required <= set(observation)
        assert observation["source_id"]
        assert observation["resource_id"]
        assert datetime.fromisoformat(observation["observed_at"].replace("Z", "+00:00")).tzinfo
        assert datetime.fromisoformat(observation["expires_at"].replace("Z", "+00:00")).tzinfo
        assert observation["status"] in {
            "VERIFIED", "ONLINE", "DEGRADED", "ERROR", "STALE", "UNKNOWN",
            "NOT_CONNECTED", "BLOCKED",
        }
        assert observation["freshness"] in {"FRESH", "STALE", "UNKNOWN"}

    assert by_id["ola.api.liveness"]["status"] == "ONLINE"
    assert by_id["ola.api.core_readiness"]["details"]["core_status"] == "READY"
    assert by_id["ola.build.source_commit"]["status"] == "UNKNOWN"
    assert by_id["ola.system.production_acceptance"]["status"] == "BLOCKED"


def test_control_overview_does_not_fabricate_unconnected_source_status(monkeypatch):
    response = _get_overview(monkeypatch)
    assert response.status_code == 200, response.text
    by_id = {item["source_id"]: item for item in response.json()["source_observations"]}

    for source_id in (
        "ola.worker.paid_order", "github.release_gate", "database.tenant_isolation",
        "billing.real_payment_status", "ola.governance.owner_rbac",
        "ola.governance.human_gate",
    ):
        observation = by_id[source_id]
        assert observation["status"] in {"UNKNOWN", "NOT_CONNECTED", "BLOCKED"}
        assert observation["last_error"] or observation["status"] == "BLOCKED"
        assert observation["freshness"] == "UNKNOWN"


def test_control_overview_is_read_only_and_does_not_leak_secrets(monkeypatch):
    secret = "control-overview-do-not-leak-9876543210"
    monkeypatch.setenv("OPENAI_API_KEY", secret)
    monkeypatch.setenv("OLA_STRIPE_SECRET_KEY", secret)
    with SessionLocal() as db:
        before = db.scalar(select(func.count()).select_from(EvidenceRecord))

    response = _get_overview(monkeypatch)
    with SessionLocal() as db:
        after = db.scalar(select(func.count()).select_from(EvidenceRecord))

    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store, private"
    assert before == after
    assert secret not in response.text
    assert "control-overview-test-owner-key-0123456789" not in response.text
    assert "postgres://" not in response.text
    assert "postgresql://" not in response.text


def test_control_overview_requires_a_dedicated_server_control_key(monkeypatch):
    monkeypatch.delenv("OLA_CONTROL_PLANE_API_KEY", raising=False)
    client = TestClient(app)
    assert client.get("/control/v1/overview").status_code == 503
    monkeypatch.setenv("OLA_CONTROL_PLANE_API_KEY", "configured-owner-key-0123456789abcdef")
    assert client.get("/control/v1/overview").status_code == 401
    assert client.get(
        "/control/v1/overview", headers={"X-OLA-Control-Key": "wrong-owner-key"}
    ).status_code == 401


def test_source_commit_is_verified_only_from_immutable_build_metadata(monkeypatch, tmp_path):
    import json

    commit = "c" * 40
    path = tmp_path / "ola-build-info.json"
    path.write_text(json.dumps({"schema": "ola-build-info/v1", "source_commit": commit}))
    path.chmod(0o444)
    tmp_path.chmod(0o555)
    monkeypatch.setenv("OLA_REQUIRE_BUILD_INFO", "1")
    monkeypatch.setenv("OLA_BUILD_INFO_PATH", str(path))
    monkeypatch.setenv("OLA_RUNTIME_COMMIT", "d" * 40)
    try:
        response = _get_overview(monkeypatch, preserve_build_info=True)
        assert response.status_code == 200, response.text
        by_id = {item["source_id"]: item for item in response.json()["source_observations"]}
        assert by_id["ola.build.source_commit"]["status"] == "VERIFIED"
        assert by_id["ola.build.source_commit"]["source_version"] == commit
    finally:
        tmp_path.chmod(0o755)


def test_mutable_build_metadata_is_never_promoted_to_verified(monkeypatch, tmp_path):
    import json

    path = tmp_path / "ola-build-info.json"
    path.write_text(json.dumps({"schema": "ola-build-info/v1", "source_commit": "e" * 40}))
    monkeypatch.setenv("OLA_REQUIRE_BUILD_INFO", "1")
    monkeypatch.setenv("OLA_BUILD_INFO_PATH", str(path))
    try:
        response = _get_overview(monkeypatch, preserve_build_info=True)
        assert response.status_code == 200, response.text
        by_id = {item["source_id"]: item for item in response.json()["source_observations"]}
        assert by_id["ola.api.core_readiness"]["details"]["core_status"] == "BLOCKED"
        assert "build_info_mutable" in by_id["ola.api.core_readiness"]["details"]["failed_checks"]
        assert by_id["ola.build.source_commit"]["status"] == "UNKNOWN"
        assert by_id["ola.build.source_commit"]["source_version"] is None
    finally:
        path.chmod(0o644)


def test_control_overview_rejects_ascii_header_against_utf8_server_key_without_500(monkeypatch):
    monkeypatch.setenv("OLA_CONTROL_PLANE_API_KEY", "é" * 40)
    client = TestClient(app, raise_server_exceptions=False)
    response = client.get(
        "/control/v1/overview", headers={"X-OLA-Control-Key": "A" * 40}
    )
    assert response.status_code == 401, response.text
