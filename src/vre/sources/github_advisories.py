"""GitHub Security Advisories enrichment for CVE research."""

from __future__ import annotations

import json
import re
import time
from typing import Any

import httpx

from vre.cache import get_cached_payload, set_cached_payload
from vre.config import settings
from vre.core.exceptions import SourceUnavailableError
from vre.sources.http import _wait_for_rate_limit

GITHUB_ADVISORIES_URL = "https://api.github.com/advisories"
_CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_MAX_RESPONSE_BYTES = 2_000_000


class GitHubAdvisoryClient:
    """Retrieve reviewed GitHub Security Advisory metadata by exact CVE identifier."""

    def __init__(
        self,
        token: str = "",
        timeout: float = 20.0,
        user_agent: str = "AutomatedPenetrationTestingToolkit/0.1",
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": user_agent,
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if token:
            headers["Authorization"] = f"Bearer {token}"
        self._client = httpx.Client(headers=headers, timeout=timeout, transport=transport)

    @staticmethod
    def _normalize(value: Any) -> dict[str, Any] | None:
        if not isinstance(value, dict):
            return None
        ghsa_id = value.get("ghsa_id")
        cve_id = value.get("cve_id")
        if not isinstance(ghsa_id, str) or not ghsa_id.startswith("GHSA-"):
            return None
        if not isinstance(cve_id, str) or not _CVE_ID.fullmatch(cve_id):
            return None
        cvss = value.get("cvss")
        normalized_cvss: dict[str, Any] = {}
        if isinstance(cvss, dict):
            score = cvss.get("score")
            if isinstance(score, (int, float)) and not isinstance(score, bool) and 0 <= score <= 10:
                normalized_cvss["score"] = float(score)
            vector = cvss.get("vector_string")
            if isinstance(vector, str) and vector.strip():
                normalized_cvss["vector_string"] = vector[:256]
        url = f"https://github.com/advisories/{ghsa_id}"
        vulnerabilities: list[dict[str, str | None]] = []
        raw_vulnerabilities = value.get("vulnerabilities")
        if isinstance(raw_vulnerabilities, list):
            for item in raw_vulnerabilities[:100]:
                if not isinstance(item, dict):
                    continue
                package = item.get("package")
                if not isinstance(package, dict):
                    continue
                ecosystem = package.get("ecosystem")
                name = package.get("name")
                vulnerable_range = item.get("vulnerable_version_range")
                patched = item.get("first_patched_version")
                patched_version = (
                    patched.get("identifier")
                    if isinstance(patched, dict)
                    and isinstance(patched.get("identifier"), str)
                    else None
                )
                if not all(isinstance(part, str) and part.strip() for part in (
                    ecosystem, name, vulnerable_range
                )):
                    continue
                vulnerabilities.append({
                    "ecosystem": ecosystem[:64],
                    "name": name[:512],
                    "vulnerable_version_range": vulnerable_range[:512],
                    "first_patched_version": patched_version[:128]
                    if isinstance(patched_version, str) else None,
                })
        return {
            "ghsa_id": ghsa_id[:64].upper(),
            "cve_id": cve_id.upper(),
            "summary": value.get("summary", "")[:1000]
            if isinstance(value.get("summary"), str)
            else "",
            "description": value.get("description", "")[:8000]
            if isinstance(value.get("description"), str)
            else "",
            "severity": value.get("severity", "").lower()
            if isinstance(value.get("severity"), str)
            else "",
            "cvss": normalized_cvss,
            "published_at": value.get("published_at")
            if isinstance(value.get("published_at"), str)
            else None,
            "updated_at": value.get("updated_at")
            if isinstance(value.get("updated_at"), str)
            else None,
            "html_url": url,
            "vulnerabilities": vulnerabilities,
        }

    def fetch_by_cve(self, cve_id: str, limit: int = 20) -> list[dict[str, Any]]:
        normalized_id = cve_id.strip().upper()
        if not _CVE_ID.fullmatch(normalized_id):
            raise ValueError("GitHub Advisory lookup requires a valid CVE identifier.")
        if not 1 <= limit <= 100:
            raise ValueError("GitHub Advisory result limit must be between 1 and 100.")
        cache_key = f"github:advisories:cve:{normalized_id}:{limit}"
        cached = get_cached_payload(cache_key)
        if isinstance(cached, dict) and isinstance(cached.get("advisories"), list):
            payload = cached["advisories"]
        else:
            payload = None
            for attempt in range(max(settings.source_retry_attempts, 1)):
                try:
                    _wait_for_rate_limit(
                        "GitHub API", settings.github_request_min_interval_seconds
                    )
                    with self._client.stream(
                        "GET",
                        GITHUB_ADVISORIES_URL,
                        params={"cve_id": normalized_id, "per_page": str(limit)},
                    ) as response:
                        if response.status_code == 404:
                            payload = []
                            break
                        if response.status_code == 429 or response.status_code >= 500:
                            if attempt + 1 < max(settings.source_retry_attempts, 1):
                                retry_after = response.headers.get("Retry-After")
                                try:
                                    delay = float(retry_after) if retry_after else 0.0
                                except ValueError:
                                    delay = 0.0
                                if delay <= 0:
                                    delay = settings.source_retry_backoff_seconds * (2**attempt)
                                time.sleep(min(max(delay, 0.0), 10.0))
                                continue
                        response.raise_for_status()
                        body = bytearray()
                        for chunk in response.iter_bytes():
                            if len(body) + len(chunk) > _MAX_RESPONSE_BYTES:
                                raise SourceUnavailableError(
                                    "GitHub Security Advisories response exceeded the size limit."
                                )
                            body.extend(chunk)
                    decoded = json.loads(body)
                    if not isinstance(decoded, list):
                        raise SourceUnavailableError(
                            "GitHub Security Advisories returned an invalid response."
                        )
                    payload = decoded
                    break
                except httpx.TransportError as exc:
                    if attempt + 1 >= max(settings.source_retry_attempts, 1):
                        raise SourceUnavailableError(
                            f"GitHub Security Advisories transport failed: {exc}"
                        ) from exc
                    delay = settings.source_retry_backoff_seconds * (2**attempt)
                    time.sleep(min(max(delay, 0.0), 10.0))
                except httpx.HTTPStatusError as exc:
                    raise SourceUnavailableError(
                        "GitHub Security Advisories request failed: "
                        f"HTTP {exc.response.status_code}."
                    ) from exc
                except ValueError as exc:
                    raise SourceUnavailableError(
                        "GitHub Security Advisories returned malformed JSON."
                    ) from exc
            if payload is None:
                raise SourceUnavailableError(
                    "GitHub Security Advisories request failed after retries."
                )
            set_cached_payload(
                cache_key,
                {"advisories": payload},
                settings.github_advisory_cache_ttl_seconds,
            )
        results = [
            normalized
            for item in payload[:limit]
            if (normalized := self._normalize(item)) is not None
            and normalized["cve_id"] == normalized_id
        ]
        return results

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> GitHubAdvisoryClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
