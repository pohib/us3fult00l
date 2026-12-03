"""Shared HTTP JSON retrieval with bounded retry/backoff."""

from __future__ import annotations

import time
from typing import Any

import httpx

from vre.config import settings
from vre.core.exceptions import SourceUnavailableError


def request_json(
    client: httpx.Client,
    url: str,
    *,
    source: str,
    params: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Fetch a JSON object, retrying transient transport and rate-limit failures."""
    attempts = max(settings.source_retry_attempts, 1)
    for attempt in range(attempts):
        try:
            response = client.get(url, params=params)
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
            if isinstance(payload, dict):
                return payload
            raise SourceUnavailableError(f"{source} returned an unexpected JSON response.")
        except (httpx.TimeoutException, httpx.TransportError) as exc:
            if attempt + 1 >= attempts:
                raise SourceUnavailableError(f"{source} request failed: {exc}") from exc
            delay = settings.source_retry_backoff_seconds * (2**attempt)
            time.sleep(min(max(delay, 0.0), 30.0))
        except (httpx.HTTPStatusError, ValueError) as exc:
            raise SourceUnavailableError(f"{source} request failed: {exc}") from exc
    raise SourceUnavailableError(f"{source} request failed after {attempts} attempts.")
