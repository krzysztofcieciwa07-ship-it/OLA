"""HTTP-boundary regression tests for signed execution and report approval body limits."""

import asyncio
import uuid

import pytest
from fastapi.testclient import TestClient

from app.main import app


MAX_SIGNED_APPROVAL_REQUEST_BYTES = 66_128
ORDER_ID = str(uuid.UUID(int=1))
SIGNED_APPROVAL_PATH = f"/checkout-orders/{ORDER_ID}/signed-approval"
SIGNED_APPROVAL_CHALLENGE_PATH = f"{SIGNED_APPROVAL_PATH}/challenge"
SIGNED_REPORT_APPROVAL_PATH = f"/checkout-orders/{ORDER_ID}/signed-report-approval"
SIGNED_REPORT_APPROVAL_CHALLENGE_PATH = f"{SIGNED_REPORT_APPROVAL_PATH}/challenge"


def _assert_streamed_body_rejected(path: str) -> None:
    body = b"{" + (b" " * MAX_SIGNED_APPROVAL_REQUEST_BYTES)
    chunks = [body[:32_768], body[32_768:]]
    sent = []

    async def receive():
        chunk = chunks.pop(0)
        return {
            "type": "http.request",
            "body": chunk,
            "more_body": bool(chunks),
        }

    async def send(message):
        sent.append(message)

    scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": b"",
        "root_path": "",
        "headers": [
            (b"host", b"testserver"),
            (b"content-type", b"application/json"),
        ],
        "client": ("127.0.0.1", 12345),
        "server": ("testserver", 80),
    }

    asyncio.run(app(scope, receive, send))

    response_start = next(
        message for message in sent if message["type"] == "http.response.start"
    )
    assert response_start["status"] == 413


@pytest.mark.parametrize(
    "path",
    [SIGNED_APPROVAL_PATH, SIGNED_REPORT_APPROVAL_PATH],
)
def test_oversized_malformed_signed_approval_is_rejected_before_json_parsing(path):
    body = b"{" + (b" " * MAX_SIGNED_APPROVAL_REQUEST_BYTES)
    response = TestClient(app).post(
        path,
        content=body,
        headers={"content-type": "application/json"},
    )
    assert response.status_code == 413


@pytest.mark.parametrize(
    "path",
    [SIGNED_APPROVAL_PATH, SIGNED_REPORT_APPROVAL_PATH],
)
def test_streaming_signed_approval_limit_applies_without_content_length(path):
    _assert_streamed_body_rejected(path)


@pytest.mark.parametrize(
    "path",
    [SIGNED_APPROVAL_CHALLENGE_PATH, SIGNED_REPORT_APPROVAL_CHALLENGE_PATH],
)
def test_oversized_signed_approval_challenge_is_rejected_before_json_parsing(path):
    body = b"{" + (b" " * MAX_SIGNED_APPROVAL_REQUEST_BYTES)
    response = TestClient(app).post(
        path,
        content=body,
        headers={"content-type": "application/json"},
    )
    assert response.status_code == 413


@pytest.mark.parametrize(
    "path",
    [SIGNED_APPROVAL_CHALLENGE_PATH, SIGNED_REPORT_APPROVAL_CHALLENGE_PATH],
)
def test_streaming_signed_approval_challenge_limit_applies_without_content_length(path):
    _assert_streamed_body_rejected(path)
