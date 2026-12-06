from fastapi.testclient import TestClient

from app.main import app


def test_live_cockpit_is_served_by_the_api_origin():
    response = TestClient(app).get("/cockpit")
    assert response.status_code == 200
    assert "text/html" in response.headers.get("content-type", "")
    assert "Live Intelligence Cockpit" in response.text
    assert "API-ONLY" in response.text
    assert "MOCK FALLBACK DISABLED" in response.text
    assert "POST /nina-run" in response.text
    assert "localStorage" not in response.text
    assert "sessionStorage" not in response.text
    assert "DEMO FALLBACK" not in response.text


def test_cockpit_telemetry_requires_tenant_authentication():
    response = TestClient(app).get("/cockpit/telemetry")
    assert response.status_code == 401
    assert response.json()["detail"] == "missing API key"
