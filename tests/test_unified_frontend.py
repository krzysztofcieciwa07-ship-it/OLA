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

    assert "/business-invoice-run" in html
    assert "/nina-run" in html
    assert "/evidence/verify" in html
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
    assert 'id="sales-revenue"' in html
    assert 'id="sales-opportunity-list"' in html
    assert 'api("/sales/opportunities"' in html
    assert "SPRZEDAŻ I CHECKOUT ZABLOKOWANE" in html
    assert "nie przyjmuje danych kontaktowych" in html
