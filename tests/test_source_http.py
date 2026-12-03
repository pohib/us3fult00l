import httpx
import pytest

from vre.core.exceptions import SourceUnavailableError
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
        with pytest.raises(SourceUnavailableError, match="Test source request failed"):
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
