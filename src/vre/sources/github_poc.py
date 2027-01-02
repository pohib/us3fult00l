"""GitHub public repository search for potential CVE PoC references.

Only repository metadata is retrieved. Repositories are never cloned or executed.
"""

import httpx

from vre.config import settings
from vre.core.exceptions import SourceUnavailableError
from vre.core.models import PoCReference
from vre.sources.http import _wait_for_rate_limit

GITHUB_REPOSITORY_SEARCH = "https://api.github.com/search/repositories"


class GitHubPoCClient:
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
        self._client = httpx.Client(
            headers=headers,
            timeout=timeout,
            transport=transport,
        )

    def find_references(self, cve_id: str, limit: int = 5) -> list[PoCReference]:
        try:
            _wait_for_rate_limit(
                "GitHub API", settings.github_request_min_interval_seconds
            )
            response = self._client.get(
                GITHUB_REPOSITORY_SEARCH,
                params={
                    "q": f"{cve_id} in:readme archived:false",
                    "sort": "updated",
                    "order": "desc",
                    "per_page": min(max(limit, 1), 10),
                },
            )
            response.raise_for_status()
            payload = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise SourceUnavailableError(f"GitHub PoC search failed: {exc}") from exc

        references: list[PoCReference] = []
        for item in payload.get("items", []):
            if not isinstance(item, dict):
                continue
            url = item.get("html_url")
            name = item.get("full_name")
            if not isinstance(url, str) or not isinstance(name, str):
                continue
            description = item.get("description")
            topics = item.get("topics", [])
            searchable = f"{name} {description or ''} {' '.join(topics)}".lower()
            looks_like_poc = any(
                term in searchable for term in ("poc", "proof-of-concept", "exploit")
            )
            references.append(
                PoCReference(
                    source="GitHub repository search",
                    url=url,
                    title=name,
                    description=description if isinstance(description, str) else None,
                    confidence="medium" if looks_like_poc else "low",
                    validated=False,
                )
            )
        return references

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "GitHubPoCClient":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
