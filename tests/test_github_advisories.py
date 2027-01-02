from __future__ import annotations

import httpx
import pytest

from vre.core.exceptions import SourceUnavailableError
from vre.sources.github_advisories import GitHubAdvisoryClient


def _advisory(**overrides):
    value = {
        "ghsa_id": "GHSA-abcd-1234-efgh",
        "cve_id": "CVE-2025-12345",
        "summary": "Example advisory",
        "description": "Detailed advisory text",
        "severity": "high",
        "cvss": {"score": 8.1, "vector_string": "CVSS:3.1/AV:N/AC:L"},
        "published_at": "2025-01-01T00:00:00Z",
        "updated_at": "2025-01-02T00:00:00Z",
        "html_url": "https://github.com/advisories/GHSA-abcd-1234-efgh",
        "vulnerabilities": [],
    }
    value.update(overrides)
    return value


def test_github_advisory_lookup_normalizes_reviewed_record(monkeypatch) -> None:
    monkeypatch.setattr("vre.sources.github_advisories.get_cached_payload", lambda key: None)
    monkeypatch.setattr("vre.sources.github_advisories.set_cached_payload", lambda *args: None)
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        assert request.url.params["cve_id"] == "CVE-2025-12345"
        assert request.url.params["per_page"] == "20"
        assert request.headers["Accept"] == "application/vnd.github+json"
        return httpx.Response(200, json=[_advisory()])

    with GitHubAdvisoryClient(transport=httpx.MockTransport(handler)) as client:
        records = client.fetch_by_cve("cve-2025-12345")

    assert len(requests) == 1
    assert records == [{
        "ghsa_id": "GHSA-ABCD-1234-EFGH",
        "cve_id": "CVE-2025-12345",
        "summary": "Example advisory",
        "description": "Detailed advisory text",
        "severity": "high",
        "cvss": {"score": 8.1, "vector_string": "CVSS:3.1/AV:N/AC:L"},
        "published_at": "2025-01-01T00:00:00Z",
        "updated_at": "2025-01-02T00:00:00Z",
        "html_url": "https://github.com/advisories/GHSA-abcd-1234-efgh",
    }]


def test_github_advisory_lookup_filters_records_without_exact_cve_match(monkeypatch) -> None:
    monkeypatch.setattr("vre.sources.github_advisories.get_cached_payload", lambda key: None)
    monkeypatch.setattr("vre.sources.github_advisories.set_cached_payload", lambda *args: None)
    records = [_advisory(), _advisory(ghsa_id="GHSA-wxyz-9876-abcd", cve_id="CVE-2024-11111")]
    transport = httpx.MockTransport(lambda request: httpx.Response(200, json=records))

    with GitHubAdvisoryClient(transport=transport) as client:
        result = client.fetch_by_cve("CVE-2025-12345")

    assert [item["ghsa_id"] for item in result] == ["GHSA-ABCD-1234-EFGH"]


@pytest.mark.parametrize("identifier", ["", "GHSA-abcd-1234-efgh", "CVE-2025-x"])
def test_github_advisory_lookup_rejects_invalid_cve_without_request(identifier: str) -> None:
    transport = httpx.MockTransport(
        lambda request: (_ for _ in ()).throw(AssertionError("unexpected request"))
    )
    with GitHubAdvisoryClient(transport=transport) as client:
        with pytest.raises(ValueError, match="valid CVE identifier"):
            client.fetch_by_cve(identifier)


def test_github_advisory_lookup_rejects_malformed_response(monkeypatch) -> None:
    monkeypatch.setattr("vre.sources.github_advisories.get_cached_payload", lambda key: None)
    monkeypatch.setattr("vre.sources.github_advisories.set_cached_payload", lambda *args: None)
    transport = httpx.MockTransport(lambda request: httpx.Response(200, json={"items": []}))
    with GitHubAdvisoryClient(transport=transport) as client:
        with pytest.raises(SourceUnavailableError, match="invalid response"):
            client.fetch_by_cve("CVE-2025-12345")


def test_github_advisory_lookup_rejects_invalid_limits() -> None:
    with GitHubAdvisoryClient(transport=httpx.MockTransport(
        lambda request: httpx.Response(200, json=[])
    )) as client:
        with pytest.raises(ValueError, match="between 1 and 100"):
            client.fetch_by_cve("CVE-2025-12345", limit=0)


def test_github_advisory_response_body_is_stream_bounded(monkeypatch) -> None:
    monkeypatch.setattr("vre.sources.github_advisories.get_cached_payload", lambda key: None)
    monkeypatch.setattr("vre.sources.github_advisories.set_cached_payload", lambda *args: None)
    oversized = b"[" + (b" " * 2_000_001) + b"]"
    transport = httpx.MockTransport(
        lambda request: httpx.Response(200, content=oversized)
    )
    with GitHubAdvisoryClient(transport=transport) as client:
        with pytest.raises(SourceUnavailableError, match="exceeded the size limit"):
            client.fetch_by_cve("CVE-2025-12345")


def test_github_advisory_normalizes_affected_package_ranges(monkeypatch) -> None:
    monkeypatch.setattr("vre.sources.github_advisories.get_cached_payload", lambda key: None)
    monkeypatch.setattr("vre.sources.github_advisories.set_cached_payload", lambda *args: None)
    record = _advisory(vulnerabilities=[{
        "package": {"ecosystem": "npm", "name": "example"},
        "vulnerable_version_range": ">= 1.0.0, < 2.0.0",
        "first_patched_version": {"identifier": "2.0.0"},
    }])
    transport = httpx.MockTransport(lambda request: httpx.Response(200, json=[record]))
    with GitHubAdvisoryClient(transport=transport) as client:
        result = client.fetch_by_cve("CVE-2025-12345")
    assert result[0]["vulnerabilities"] == [{
        "ecosystem": "npm",
        "name": "example",
        "vulnerable_version_range": ">= 1.0.0, < 2.0.0",
        "first_patched_version": "2.0.0",
    }]


def test_github_advisory_client_applies_shared_request_pacing(monkeypatch) -> None:
    monkeypatch.setattr("vre.sources.github_advisories.get_cached_payload", lambda key: None)
    monkeypatch.setattr("vre.sources.github_advisories.set_cached_payload", lambda *args: None)
    waits: list[tuple[str, float]] = []
    monkeypatch.setattr(
        "vre.sources.github_advisories._wait_for_rate_limit",
        lambda source, interval: waits.append((source, interval)),
    )
    transport = httpx.MockTransport(lambda request: httpx.Response(200, json=[]))
    with GitHubAdvisoryClient(transport=transport) as client:
        assert client.fetch_by_cve("CVE-2025-12345") == []
    assert waits == [("GitHub API", 1.0)]
