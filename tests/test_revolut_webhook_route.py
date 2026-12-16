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



def test_internal_refund_reconciliation_requires_worker_token_and_calls_reconciler(monkeypatch):
    token = "refund-reconcile-worker-" + ("w" * 40)
    monkeypatch.setenv("OLA_EXECUTION_WORKER_TOKEN", token)
    calls = []
    monkeypatch.setattr(
        main,
        "reconcile_pending_revolut_refunds",
        lambda *, limit: calls.append(limit) or {"status": "COMPLETED", "checked": 0},
    )
    client = TestClient(main.app)

    denied = client.post("/internal/revolut/refunds/reconcile?limit=5")
    assert denied.status_code == 401

    accepted = client.post(
        "/internal/revolut/refunds/reconcile?limit=5",
        headers={"X-OLA-Worker-Token": token},
    )
    assert accepted.status_code == 200
    assert accepted.json() == {"status": "COMPLETED", "checked": 0}
    assert calls == [5]


def test_internal_refund_reconciliation_rejects_invalid_limit(monkeypatch):
    token = "refund-reconcile-worker-" + ("w" * 40)
    monkeypatch.setenv("OLA_EXECUTION_WORKER_TOKEN", token)
    client = TestClient(main.app)
    response = client.post(
        "/internal/revolut/refunds/reconcile?limit=21",
        headers={"X-OLA-Worker-Token": token},
    )
    assert response.status_code == 400


def test_canonical_revolut_reconcile_route_is_registered_and_protected(monkeypatch):
    routes = {route.path for route in main.app.routes}
    assert "/internal/revolut/reconcile" in routes

    token = "revolut-reconcile-worker-" + ("w" * 40)
    monkeypatch.setenv("OLA_EXECUTION_WORKER_TOKEN", token)
    calls = []
    monkeypatch.setattr(
        main,
        "reconcile_pending_revolut_refunds",
        lambda *, limit: calls.append(limit) or {"status": "COMPLETED", "checked": 0},
    )
    client = TestClient(main.app)

    denied = client.post("/internal/revolut/reconcile?limit=3")
    assert denied.status_code == 401

    accepted = client.post(
        "/internal/revolut/reconcile?limit=3",
        headers={"X-OLA-Worker-Token": token},
    )
    assert accepted.status_code == 200
    assert accepted.json() == {"status": "COMPLETED", "checked": 0}
    assert calls == [3]


def test_staging_compose_passes_revolut_webhook_registration_and_sandbox_defaults():
    from pathlib import Path

    compose = (
        Path(__file__).resolve().parents[1] / "deploy" / "staging" / "compose.yaml"
    ).read_text(encoding="utf-8")
    api = compose.split("  ola:\n", 1)[1].split("\n  ola-paid-order-worker:", 1)[0]
    worker = compose.split("  ola-paid-order-worker:\n", 1)[1].split("\nvolumes:", 1)[0]

    assert sum(
        line.strip().startswith("REVOLUT_WEBHOOK_ID:")
        for line in api.splitlines()
    ) == 1
    assert 'REVOLUT_WEBHOOK_ID: "${REVOLUT_WEBHOOK_ID:-}"' in api
    assert 'REVOLUT_WEBHOOK_SECRET: "${REVOLUT_WEBHOOK_SECRET:-}"' in api
    assert 'REVOLUT_ENVIRONMENT: "${REVOLUT_ENVIRONMENT:-sandbox}"' in api
    assert 'REVOLUT_LIVE_PAYMENTS_ENABLED: "${REVOLUT_LIVE_PAYMENTS_ENABLED:-false}"' in api

    for block in (api, worker):
        assert 'REVOLUT_MERCHANT_API_KEY: "${REVOLUT_MERCHANT_API_KEY:-}"' in block
        assert 'REVOLUT_API_SIGNING_REQUIRED: "${REVOLUT_API_SIGNING_REQUIRED:-}"' in block

    assert 'OLA_REVOLUT_REFUND_RECONCILE_INTERVAL_SECONDS: "${OLA_REVOLUT_REFUND_RECONCILE_INTERVAL_SECONDS:-600}"' in worker
