from pathlib import Path

from fastapi.testclient import TestClient

from app.main import app


ROOT = Path(__file__).resolve().parents[1]
CLIENT = TestClient(app)


def test_legacy_revenue_page_redirects_to_the_unified_product_section():
    html = (ROOT / "revenue" / "index.html").read_text(encoding="utf-8")
    assert 'http-equiv="refresh"' in html
    assert "url=../#revenue" in html
    assert 'href="../#revenue"' in html
    assert "buy.stripe.com" not in html


def test_checkout_is_still_disabled_in_the_unified_product_section():
    html = CLIENT.get("/").text
    assert 'id="panel-revenue"' in html
    assert "SPRZEDAŻ I CHECKOUT ZABLOKOWANE" in html
    assert 'aria-disabled="true"' in html
    assert "buy.stripe.com" not in html
    assert "Checkout / płatności" in html
    assert "WYŁĄCZONY" in html
