import httpx

from vre.sources.github_poc import GITHUB_REPOSITORY_SEARCH, GitHubPoCClient


def test_github_poc_search_returns_unvalidated_public_reference() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "api.github.com"
        assert request.url.path == "/search/repositories"
        assert "CVE-2024-12345" in request.url.params["q"]
        return httpx.Response(
            200,
            json={
                "items": [
                    {
                        "full_name": "researcher/CVE-2024-12345-poc",
                        "html_url": "https://github.com/researcher/CVE-2024-12345-poc",
                        "description": "Proof of concept for CVE-2024-12345",
                    }
                ]
            },
        )

    with GitHubPoCClient(transport=httpx.MockTransport(handler)) as client:
        results = client.find_references("CVE-2024-12345")
    assert len(results) == 1
    assert results[0].source == "GitHub repository search"
    assert results[0].confidence == "medium"
    assert results[0].validated is False


def test_github_poc_search_uses_repository_search_endpoint() -> None:
    assert GITHUB_REPOSITORY_SEARCH == "https://api.github.com/search/repositories"
