from fastapi.testclient import TestClient

from app import main


def test_revolut_webhook_offloads_sync_processing_to_starlette_threadpool(monkeypatch):
    calls = []

    async def fake_threadpool(func, *args):
        calls.append((func, args))
        return {"status": "THREADPOOL_PROCESSED"}

    monkeypatch.setattr(main, "run_in_threadpool", fake_threadpool)
    response = TestClient(main.app).post(
        "/revolut/webhook",
        content=b'{"event":"ORDER_COMPLETED","order_id":"00000000-0000-4000-8000-000000000001"}',
        headers={
            "Revolut-Request-Timestamp": "1760000000000",
            "Revolut-Signature": "v1=" + ("0" * 64),
        },
    )

    assert response.status_code == 200
    assert response.json() == {"status": "THREADPOOL_PROCESSED"}
    assert len(calls) == 1
    assert calls[0][0] is main.process_revolut_event


def test_revolut_webhook_rejects_oversized_content_length_before_reading_body():
    response = TestClient(main.app).post(
        "/revolut/webhook",
        content=b"",
        headers={"Content-Length": str(main.REVOLUT_WEBHOOK_MAX_BODY_BYTES + 1)},
    )
    assert response.status_code == 413
