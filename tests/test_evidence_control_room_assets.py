from pathlib import Path

from fastapi.testclient import TestClient

import app.main as main_module
from app.main import app


CLIENT = TestClient(app)
WEB_ROOT = Path(main_module.__file__).resolve().parent.parent / "web"
ASSET_HEADERS = {
    "cache-control": "no-store, private",
    "pragma": "no-cache",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "cross-origin-resource-policy": "same-origin",
}


def test_control_room_root_serves_exact_tracked_html_with_restrictive_csp():
    expected = (WEB_ROOT / "index.html").read_text(encoding="utf-8")
    response = CLIENT.get("/")

    assert response.status_code == 200
    assert response.text == expected
    for name, value in ASSET_HEADERS.items():
        assert response.headers[name] == value
    policy = response.headers["content-security-policy"]
    assert "default-src 'none'" in policy
    assert "script-src 'self'" in policy
    assert "style-src 'self'" in policy
    assert "connect-src 'self'" in policy
    assert "frame-ancestors 'none'" in policy
    assert "base-uri 'none'" in policy
    assert "form-action 'self'" in policy


def test_control_room_module_is_same_origin_no_store_and_exact():
    expected = (WEB_ROOT / "evidence-control-room.mjs").read_text(encoding="utf-8")
    response = CLIENT.get("/evidence-control-room.mjs")

    assert response.status_code == 200
    assert response.text == expected
    assert response.headers["content-type"].startswith("application/javascript")
    for name, value in ASSET_HEADERS.items():
        assert response.headers[name] == value


def test_control_room_stylesheet_is_same_origin_no_store_and_exact():
    expected = (WEB_ROOT / "evidence-control-room.css").read_text(encoding="utf-8")
    response = CLIENT.get("/evidence-control-room.css")

    assert response.status_code == 200
    assert response.text == expected
    assert response.headers["content-type"].startswith("text/css")
    for name, value in ASSET_HEADERS.items():
        assert response.headers[name] == value


def test_control_room_module_fails_closed_when_missing(monkeypatch, tmp_path):
    monkeypatch.setattr(main_module, "_EVIDENCE_CONTROL_ROOM_ASSET_ROOT", tmp_path)

    response = CLIENT.get("/evidence-control-room.mjs")

    assert response.status_code == 503
    assert response.json()["detail"] == "Evidence Control Room asset is unavailable"


def test_control_room_html_has_no_inline_script_or_browser_storage():
    page = CLIENT.get("/").text.lower()
    script = CLIENT.get("/evidence-control-room.mjs").text.lower()

    assert "<script>" not in page
    assert 'type="module"' in page
    assert "localstorage" not in script
    assert "sessionstorage" not in script
    assert "document.cookie" not in script
    assert "innerhtml" not in script
    assert "textcontent" in script
    assert "aria-live" in page
    assert "pagehide" in script
    assert 'credentials: "omit"' in script
    assert "createobjecturl" in script
    assert "revokeobjecturl" in script
    assert "link.download" in script
    assert "blob" in script

    assert 'id="llm-count"' in page
    assert 'id="replay-scope"' in page
    assert 'id="verification-details"' in page
    assert "response_ids" in script
    assert "replay_limitations" in script
    assert "innerhtml" not in script
    assert "http://" not in script
    assert "https://" not in script