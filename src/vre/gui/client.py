"""HTTP client used by the native GUI; the GUI never connects to PostgreSQL."""

from __future__ import annotations

import hashlib
import hmac
from pathlib import Path
from typing import Any

import httpx


class ApiClientError(RuntimeError):
    """Readable API transport or response error."""


class ApiClient:
    def __init__(
        self,
        base_url: str,
        token: str,
        *,
        timeout: float = 15.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self._client = httpx.Client(
            base_url=self.base_url,
            timeout=timeout,
            headers={"Authorization": f"Bearer {token}"} if token else {},
            transport=transport,
        )

    def close(self) -> None:
        self._client.close()

    def request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, object] | None = None,
        json: dict[str, object] | None = None,
    ) -> Any:
        try:
            response = self._client.request(
                method,
                path,
                params=params,
                json=json,
            )
        except httpx.HTTPError as exc:
            raise ApiClientError(f"Cannot reach APTT API: {exc}") from exc
        if response.is_error:
            try:
                payload = response.json()
                detail = (
                    payload.get("detail", payload)
                    if isinstance(payload, dict) else payload
                )
            except ValueError:
                detail = response.text[:1000]
            raise ApiClientError(f"APTT API returned {response.status_code}: {detail}")
        if response.status_code == 204:
            return None
        try:
            return response.json()
        except ValueError as exc:
            raise ApiClientError("APTT API returned a non-JSON response.") from exc

    def get(
        self, path: str, *, params: dict[str, object] | None = None
    ) -> Any:
        return self.request("GET", path, params=params)

    def post(self, path: str, payload: dict[str, object]) -> Any:
        return self.request("POST", path, json=payload)

    def put(self, path: str, payload: dict[str, object]) -> Any:
        return self.request("PUT", path, json=payload)

    def delete(self, path: str) -> Any:
        return self.request("DELETE", path)

    def download_to_file(self, path: str, destination: str) -> dict[str, object]:
        """Download an immutable API artifact directly to the chosen local path."""
        try:
            response = self._client.get(path)
        except httpx.HTTPError as exc:
            raise ApiClientError(f"Cannot download from APTT API: {exc}") from exc
        if response.is_error:
            try:
                payload = response.json()
                detail = (
                    payload.get("detail", payload)
                    if isinstance(payload, dict) else payload
                )
            except ValueError:
                detail = response.text[:1000]
            raise ApiClientError(
                f"APTT API returned {response.status_code}: {detail}"
            )
        digest = hashlib.sha256(response.content).hexdigest()
        expected_digest = response.headers.get("X-Content-SHA256")
        if expected_digest and not hmac.compare_digest(digest, expected_digest):
            raise ApiClientError(
                "Downloaded artifact SHA-256 does not match the API response metadata."
            )
        output = Path(destination)
        written = output.write_bytes(response.content)
        return {
            "path": str(output),
            "size_bytes": written,
            "sha256": digest,
        }
