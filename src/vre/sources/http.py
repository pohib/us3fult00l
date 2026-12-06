"""Shared HTTP JSON retrieval with bounded retry/backoff."""

from __future__ import annotations

import json
import time
from threading import Lock
from typing import Any, Literal

import httpx

from vre.config import settings
from vre.core.exceptions import (\n    SourceMalformedResponseError,\n    SourceNotFoundError,\n    SourceRateLimitedError,\n    SourceTransportError,\n    SourceUnavailableError,\n)

_LAST_REQUEST_AT: dict[str, float] = {}
_RATE_LIMIT_LOCK = Lock()


def _wait_for_rate_limit(source: str, interval_seconds: float) -> None:
    if interval_seconds <= 0:
        return
    with _RATE_LIMIT_LOCK:
        now = time.monotonic()
        last_request = _LAST_REQUEST_AT.get(source)
        if last_request is not None:
            delay = interval_seconds - (now - last_request)
            if delay > 0:
                time.sleep(delay)
                now = time.monotonic()
        _LAST_REQUEST_AT[source] = now


def request_json(
    client: httpx.Client,
    url: str,
    *,
    source: str,
    params: dict[str, str] | None = None,
    min_interval_seconds: float = 0.0,
    method: Literal["GET", "POST"] = "GET",
    json_body: dict[str, Any] | None = None,
    max_response_bytes: int | None = None,
) -> dict[str, Any]:
    """Fetch a JSON object, retrying transient failures and optionally bounding its body."""
    if max_response_bytes is not None and max_response_bytes < 1:
        raise ValueError("max_response_bytes must be a positive integer.")
    attempts = max(settings.source_retry_attempts, 1)
    for attempt in range(attempts):
        try:
            _wait_for_rate_limit(source, min_interval_seconds)
            if max_response_bytes is None:
                response = client.request(method, url, params=params, json=json_body)
                if response.status_code == 429 or response.status_code >= 500:
                    if attempt + 1 < attempts:
                        retry_after = response.headers.get("Retry-After")
                        try:
                            delay = float(retry_after) if retry_after else 0.0
                        except ValueError:
                            delay = 0.0
                        if delay <= 0:
                            delay = settings.source_retry_backoff_seconds * (2**attempt)
                        time.sleep(min(max(delay, 0.0), 30.0))
                        continue
                response.raise_for_status()
                payload = response.json()
            else:
                with client.stream(
                    method, url, params=params, json=json_body
                ) as response:
                    if response.status_code == 429 or response.status_code >= 500:
                        if attempt + 1 < attempts:
                            retry_after = response.headers.get("Retry-After")
                            try:
                                delay = float(retry_after) if retry_after else 0.0
                            except ValueError:
                                delay = 0.0
                            if delay <= 0:
                                delay = settings.source_retry_backoff_seconds * (2**attempt)
                            time.sleep(min(max(delay, 0.0), 30.0))
                            continue
                    response.raise_for_status()
                    body = bytearray()
                    for chunk in response.iter_bytes():
                        if len(body) + len(chunk) > max_response_bytes:
                            raise SourceMalformedResponseError(
                                f"{source} response exceeded the {max_response_bytes}-byte limit."
                            )
                        body.extend(chunk)
                    payload = json.loads(body)
            if isinstance(payload, dict):
                return payload
            raise SourceMalformedResponseError(
                f"{source} returned an unexpected JSON response."
            )
        except httpx.TransportError as exc:
            if attempt + 1 >= attempts:
                raise SourceTransportError(
                    f"{source} transport failed: {exc}"
                ) from exc
            delay = settings.source_retry_backoff_seconds * (2**attempt)
            time.sleep(min(max(delay, 0.0), 30.0))
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code == 404:
                raise SourceNotFoundError(
                    f"{source} has no record at the requested URL."
                ) from exc
            if exc.response.status_code == 429:
                raise SourceRateLimitedError(
                    f"{source} rate limit remained active after retries."
                ) from exc
            raise SourceUnavailableError(f"{source} request failed: {exc}") from exc
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise SourceMalformedResponseError(
                f"{source} returned malformed JSON: {exc}"
            ) from exc
        except ValueError as exc:
            raise SourceMalformedResponseError(
                f"{source} returned an invalid response: {exc}"
            ) from exc
    raise SourceUnavailableError(f"{source} request failed after {attempts} attempts.")
