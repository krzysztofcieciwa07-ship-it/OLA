from fastapi.testclient import TestClient

from app.main import app


def test_human_gate_workbench_serves_same_origin_no_store_assets():
    client = TestClient(app)

    page = client.get("/human-gate")
    script = client.get("/human-gate.js")
    assert page.status_code == 200
    assert "Signed Human Gate" in page.text
    assert '<button type="submit" disabled>Verify and queue approval</button>' in page.text
    assert "Generate challenge and inspect advisory" in page.text
    assert 'type="password"' in page.text
    assert "/human-gate.js" in page.text
    assert "order-bound Vantage advisory" in script.text
    assert "order_preview" in script.text
    assert "task_sha256" in script.text
    assert "/human-gate.css" in page.text
    assert page.headers["cache-control"] == "no-store, private"
    assert page.headers["x-content-type-options"] == "nosniff"
    assert page.headers["referrer-policy"] == "no-referrer"
    policy = page.headers["content-security-policy"]
    assert "default-src 'none'" in policy
    assert "script-src 'self'" in policy
    assert "connect-src 'self'" in policy
    assert "frame-ancestors 'none'" in policy

    assert script.status_code == 200
    assert script.headers["content-type"].startswith("application/javascript")
    assert script.headers["cache-control"] == "no-store, private"

    stylesheet = client.get("/human-gate.css")
    assert stylesheet.status_code == 200
    assert stylesheet.headers["content-type"].startswith("text/css")
    assert stylesheet.headers["cache-control"] == "no-store, private"


def test_human_gate_workbench_never_persists_tokens_or_html_injects_response_data():
    client = TestClient(app)
    page = client.get("/human-gate").text
    script = client.get("/human-gate.js").text.lower()

    assert 'autocomplete="off"' in page
    assert 'name="oidc_token"' in page
    assert "localstorage" not in script
    assert "sessionstorage" not in script
    assert "document.cookie" not in script
    assert "innerhtml" not in script
    assert "textcontent" in script
    assert 'pagehide' in script
    assert 'const orderid = activeorderid' in script
    assert 'generate a fresh challenge for the current order' in script
    assert 'addeventlistener("input"' in script
    assert 'tokeninput.value = ""' in script
    assert "credentials: \"omit\"" in script
    assert "cache: \"no-store\"" in script
    assert "crypto.subtle" not in script
    assert "private key" in page.lower()
    assert "production" in page.lower()
