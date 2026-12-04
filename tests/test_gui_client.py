from __future__ import annotations

import httpx
import pytest

from vre.gui.client import ApiClient, ApiClientError


def test_gui_api_client_sends_bearer_token_and_decodes_json() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/health"
        assert request.headers["Authorization"] == "Bearer gui-test-token"
        return httpx.Response(200, json={"status": "ok"})

    client = ApiClient(
        "http://127.0.0.1:8765/",
        "gui-test-token",
        transport=httpx.MockTransport(handler),
    )
    try:
        assert client.get("/health") == {"status": "ok"}
    finally:
        client.close()


def test_gui_api_client_reports_api_error_details() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(403, json={"detail": "Invalid bearer token"})

    client = ApiClient(
        "http://aptt.test",
        "bad-token",
        transport=httpx.MockTransport(handler),
    )
    try:
        with pytest.raises(ApiClientError, match="Invalid bearer token"):
            client.get("/health")
    finally:
        client.close()


def test_gui_api_client_rejects_non_json_success_response() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="not-json")

    client = ApiClient(
        "http://aptt.test",
        "token",
        transport=httpx.MockTransport(handler),
    )
    try:
        with pytest.raises(ApiClientError, match="non-JSON"):
            client.get("/health")
    finally:
        client.close()
