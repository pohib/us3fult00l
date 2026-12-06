import httpx
import pytest

from vre.core.exceptions import (\n    SourceMalformedResponseError,\n    SourceNotFoundError,\n    SourceRateLimitedError,\n    SourceUnavailableError,\n)
from vre.sources.http import request_json


def test_request_json_retries_transient_server_errors(monkeypatch) -> None:
    from vre.config import settings

    monkeypatch.setattr(settings, "source_retry_attempts", 3)
    monkeypatch.setattr("vre.sources.http.time.sleep", lambda _: None)
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls < 3:
            return httpx.Response(503, json={"error": "temporarily unavailable"})
        return httpx.Response(200, json={"ok": True})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        result = request_json(client, "https://source.example/api", source="Test source")

    assert result == {"ok": True}
    assert calls == 3


def test_request_json_does_not_retry_permanent_client_errors(monkeypatch) -> None:
    from vre.config import settings

    monkeypatch.setattr(settings, "source_retry_attempts", 3)
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(404, json={"error": "not found"})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(SourceNotFoundError, match="no record"):
            request_json(client, "https://source.example/api", source="Test source")

    assert calls == 1



def test_request_json_applies_per_source_minimum_interval(monkeypatch) -> None:
    from vre.sources import http as source_http

    clock = 100.0
    sleeps: list[float] = []

    def monotonic() -> float:
        return clock

    def sleep(delay: float) -> None:
        nonlocal clock
        sleeps.append(delay)
        clock += delay

    monkeypatch.setattr(source_http.time, "monotonic", monotonic)
    monkeypatch.setattr(source_http.time, "sleep", sleep)
    source_http._LAST_REQUEST_AT.pop("rate-limit-test", None)

    source_http._wait_for_rate_limit("rate-limit-test", 1.0)
    source_http._wait_for_rate_limit("rate-limit-test", 1.0)

    assert sleeps == [1.0]
    source_http._LAST_REQUEST_AT.pop("rate-limit-test", None)


def test_request_json_rejects_response_over_configured_size_limit() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"payload": "too large"})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(SourceUnavailableError, match="exceeded the 5-byte limit"):
            request_json(
                client,
                "https://source.example/api",
                source="Test source",
                max_response_bytes=5,
            )


def test_request_json_rejects_non_positive_response_limit() -> None:
    transport = httpx.MockTransport(
        lambda request: httpx.Response(200, json={})
    )
    with httpx.Client(transport=transport) as client:
        with pytest.raises(ValueError, match="positive integer"):
            request_json(
                client,
                "https://source.example/api",
                source="Test source",
                max_response_bytes=0,
            )


def test_request_json_classifies_404_without_retrying() -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(404, json={"error": "missing"})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(SourceNotFoundError):
            request_json(client, "https://source.example/api", source="Test source")
    assert calls == 1


def test_request_json_classifies_persistent_rate_limiting(monkeypatch) -> None:
    from vre.config import settings

    monkeypatch.setattr(settings, "source_retry_attempts", 2)
    monkeypatch.setattr("vre.sources.http.time.sleep", lambda _: None)
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(429, json={"error": "rate limited"})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(SourceRateLimitedError, match="rate limit"):
            request_json(client, "https://source.example/api", source="Test source")
    assert calls == 2


def test_request_json_classifies_malformed_json() -> None:
    with httpx.Client(
        transport=httpx.MockTransport(
            lambda request: httpx.Response(200, content=b"{not-json")
        )
    ) as client:
        with pytest.raises(SourceMalformedResponseError, match="malformed JSON"):
            request_json(client, "https://source.example/api", source="Test source")
