import httpx

from vre.sources.cisa_kev import CISAKEVClient, CISA_KEV_URL
from vre.sources.nvd import NVDClient


def test_nvd_keyword_response_is_cached_between_clients(tmp_path, monkeypatch) -> None:
    from vre.config import settings

    monkeypatch.setattr(settings, "database_url", f"sqlite:///{tmp_path / 'sources.db'}")
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(200, json={"vulnerabilities": []})

    for _ in range(2):
        with NVDClient(transport=httpx.MockTransport(handler)) as client:
            assert client.fetch_by_keyword("OpenSSH 9.3p1") == []

    assert calls == 1


def test_kev_catalog_is_cached_between_clients(tmp_path, monkeypatch) -> None:
    from vre.config import settings

    monkeypatch.setattr(settings, "database_url", f"sqlite:///{tmp_path / 'kev.db'}")
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        assert str(request.url) == CISA_KEV_URL
        calls += 1
        return httpx.Response(
            200,
            json={
                "vulnerabilities": [
                    {"cveID": "CVE-2024-11111", "vendorProject": "Example"}
                ]
            },
        )

    for _ in range(2):
        with CISAKEVClient(transport=httpx.MockTransport(handler)) as client:
            assert "CVE-2024-11111" in client.get_catalog()

    assert calls == 1
