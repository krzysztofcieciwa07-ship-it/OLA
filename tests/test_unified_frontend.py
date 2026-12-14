from fastapi.testclient import TestClient

from app.main import app


CLIENT = TestClient(app)


def test_root_and_legacy_revenue_url_serve_the_same_unified_frontend():
    root = CLIENT.get("/")
    revenue = CLIENT.get("/revenue")

    assert root.status_code == 200
    assert revenue.status_code == 200
    assert root.headers["content-type"].startswith("text/html")
    assert revenue.headers["content-type"].startswith("text/html")
    assert root.content == revenue.content


def test_unified_frontend_contains_all_primary_modules_and_no_live_checkout():
    response = CLIENT.get("/")
    assert response.status_code == 200
    html = response.text

    for marker in (
        'id="panel-overview"',
        'id="panel-work"',
        'id="panel-evidence"',
        'id="panel-revenue"',
        'id="chat-button"',
        'id="run-button"',
        'id="audit-button"',
        'id="invoice-button"',
        'id="verify-button"',
        'id="evidence-button"',
        'id="sales-form"',
        'id="sales-load-button"',
        'id="sales-opportunity-list"',
    ):
        assert marker in html

    javascript = CLIENT.get("/assets/ola.js")
    stylesheet = CLIENT.get("/assets/ola.css")
    assert javascript.status_code == 200
    assert javascript.headers["content-type"].startswith("application/javascript")
    assert javascript.headers["cache-control"] == "no-store"
    assert stylesheet.status_code == 200
    assert stylesheet.headers["content-type"].startswith("text/css")
    assert stylesheet.headers["cache-control"] == "no-store"
    assert "<script>" not in html and "<style>" not in html
    assert ' style="' not in html
    assert '<script src="/assets/ola.js" defer></script>' in html
    assert '<link rel="stylesheet" href="/assets/ola.css">' in html
    assert "/business-invoice-run" in javascript.text
    assert "/nina-run" in javascript.text
    assert "/evidence/verify" in javascript.text
    assert "SPRZEDAŻ I CHECKOUT ZABLOKOWANE" in html
    assert 'aria-disabled="true"' in html
    assert 'for="key"' in html
    assert 'for="input"' in html

def test_unified_frontend_exposes_the_pseudonymous_sales_pipeline():
    html = CLIENT.get("/").text
    assert 'id="panel-revenue"' in html
    assert 'id="sales-form"' in html
    assert 'id="sales-count"' in html
    assert 'id="sales-value"' in html
    assert 'id="sales-estimate-count"' in html
    assert 'id="sales-revenue"' in html
    assert 'id="sales-opportunity-list"' in html
    assert 'api("/sales/opportunities"' in CLIENT.get("/assets/ola.js").text
    assert "SPRZEDAŻ I CHECKOUT ZABLOKOWANE" in html
    assert "nie przyjmuje danych kontaktowych" in html

def test_product_pages_receive_browser_security_headers_and_no_store():
    for path in ("/", "/revenue"):
        response = CLIENT.get(path)
        assert response.status_code == 200
        assert response.headers["cache-control"] == "no-store"
        assert response.headers["x-content-type-options"] == "nosniff"
        assert response.headers["x-frame-options"] == "DENY"
        assert response.headers["referrer-policy"] == "no-referrer"
        assert response.headers["cross-origin-opener-policy"] == "same-origin"
        policy = response.headers["content-security-policy"]
        assert "default-src 'none'" in policy
        assert "script-src 'self'" in policy
        assert "style-src 'self'" in policy
        assert "unsafe-inline" not in policy
        assert "connect-src 'self'" in policy
        assert "base-uri 'none'" in policy
        assert "frame-ancestors 'none'" in policy


def test_authenticated_api_responses_are_never_cached_even_on_auth_failure():
    response = CLIENT.get(
        "/evidence/verify",
        headers={"X-API-Key": "not-a-valid-key"},
    )
    assert response.status_code == 401
    assert response.headers["cache-control"] == "no-store, private"
    assert response.headers["pragma"] == "no-cache"
    assert response.headers["x-content-type-options"] == "nosniff"
