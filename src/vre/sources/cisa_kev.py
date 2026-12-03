"""CISA Known Exploited Vulnerabilities catalog adapter."""

from typing import Any

import httpx

from vre.cache import get_cached_payload, set_cached_payload
from vre.config import settings
from vre.core.exceptions import SourceUnavailableError

CISA_KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)


class CISAKEVClient:
    """Retrieve CISA KEV membership; KEV means exploited somewhere, not on this host."""

    def __init__(
        self,
        timeout: float = 20.0,
        user_agent: str = "VulnerabilityResearchEngine/0.1",
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._client = httpx.Client(
            headers={"User-Agent": user_agent},
            timeout=timeout,
            transport=transport,
        )
        self._catalog: dict[str, dict[str, Any]] | None = None

    def get_catalog(self) -> dict[str, dict[str, Any]]:
        if self._catalog is not None:
            return self._catalog
        cached = get_cached_payload("cisa:kev:catalog")
        if isinstance(cached, dict):
            vulnerabilities = cached.get("vulnerabilities", [])
            self._catalog = {
                item["cveID"].upper(): item
                for item in vulnerabilities
                if isinstance(item, dict) and isinstance(item.get("cveID"), str)
            }
            return self._catalog
        try:
            response = self._client.get(CISA_KEV_URL)
            response.raise_for_status()
            payload = response.json()
            if isinstance(payload, dict):
                set_cached_payload(\n                    "cisa:kev:catalog", payload, settings.kev_cache_ttl_seconds\n                )
        except (httpx.HTTPError, ValueError) as exc:
            raise SourceUnavailableError(f"CISA KEV request failed: {exc}") from exc
        vulnerabilities = payload.get("vulnerabilities", [])
        self._catalog = {
            item["cveID"].upper(): item
            for item in vulnerabilities
            if isinstance(item, dict) and isinstance(item.get("cveID"), str)
        }
        return self._catalog

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "CISAKEVClient":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
