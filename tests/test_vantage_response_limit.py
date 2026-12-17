"""Bound Vantage response memory before buffering untrusted provider data."""
import httpx
import pytest

from app.vantage_client import VantagePolicyError, request_verified_vantage_decision


class ChunkStream(httpx.SyncByteStream):
    def __init__(self, chunks):
        self.chunks = chunks
        self.yielded = 0

    def __iter__(self):
        for chunk in self.chunks:
            self.yielded += len(chunk)
            yield chunk


def test_vantage_response_limit_is_enforced_during_streaming(monkeypatch):
    monkeypatch.setenv("VANTAGE_POLICY_URL", "https://vantage.example/v1/decisions")
    monkeypatch.setenv("OLA_VANTAGE_HMAC_SECRET", "x" * 32)
    monkeypatch.setenv("OLA_VANTAGE_EXPECTED_SOURCE_COMMIT", "a" * 40)

    stream = ChunkStream([b"x" * 8192, b"y" * 8192, b"z" * 1])
    transport = httpx.MockTransport(
        lambda request: httpx.Response(200, stream=stream)
    )
    real_client = httpx.Client

    class StreamingClient:
        def __init__(self, **kwargs):
            self.client = real_client(transport=transport, **kwargs)

        def __enter__(self):
            self.client.__enter__()
            return self

        def __exit__(self, *args):
            return self.client.__exit__(*args)

        def stream(self, *args, **kwargs):
            return self.client.stream(*args, **kwargs)

    monkeypatch.setattr("app.vantage_client.httpx.Client", StreamingClient)

    with pytest.raises(VantagePolicyError, match="response exceeded size bound"):
        request_verified_vantage_decision(
            tenant_id="tenant-test",
            operation_id="operation-test",
            action="safe_expression",
            task_text="bounded test",
        )

    assert stream.yielded == 16385
