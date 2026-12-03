from fastapi.testclient import TestClient

from vre.api.app import app

client = TestClient(app)


def test_health() -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_parse_endpoint_accepts_pasted_nmap_output(monkeypatch) -> None:
    from vre.core.models import ServiceResearch

    monkeypatch.setattr(
        "vre.api.app.research_services",
        lambda services: ([ServiceResearch(fingerprint=item) for item in services], [], []),
    )
    response = client.post(
        "/v1/parse",
        json={
            "raw_text": (
                "Nmap scan report for 192.0.2.10\n"
                "PORT   STATE SERVICE VERSION\n"
                "22/tcp open ssh OpenSSH 9.3p1"
            )
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert body["services"][0]["fingerprint"]["product"] == "OpenSSH"


def test_analyze_endpoint_returns_nuclei_findings() -> None:
    response = client.post(
        "/v1/analyze",
        json={
            "raw_text": (
                '{"template-id":"exposed-panel",'
                '"info":{"name":"Exposed panel","severity":"medium"},'
                '"host":"https://192.0.2.44",'
                '"matched-at":"https://192.0.2.44/admin"}'
            )
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert body["parser"] == "nuclei_json"
    assert body["findings"][0]["title"] == "Exposed panel"


def test_analysis_report_is_available_in_local_history(tmp_path, monkeypatch) -> None:
    from vre.config import settings
    from vre.core.models import ServiceResearch

    monkeypatch.setattr(settings, "database_url", f"sqlite:///{tmp_path / 'api.db'}")
    monkeypatch.setattr(
        "vre.api.app.research_services",
        lambda services: ([ServiceResearch(fingerprint=item) for item in services], [], []),
    )
    response = client.post(
        "/v1/analyze",
        json={
            "raw_text": (
                "Nmap scan report for 192.0.2.10\n"
                "PORT   STATE SERVICE VERSION\n"
                "22/tcp open ssh OpenSSH 9.3p1"
            ),
            "format": "nmap",
        },
    )
    assert response.status_code == 200

    history = client.get("/v1/reports")
    assert history.status_code == 200
    reports = history.json()["reports"]
    assert len(reports) == 1

    report = client.get(f"/v1/reports/{reports[0]['id']}")
    assert report.status_code == 200
    assert report.json()["services"][0]["fingerprint"]["product"] == "OpenSSH"


def test_api_report_history_returns_404_for_missing_report() -> None:
    response = client.get("/v1/reports/987654321")
    assert response.status_code == 404
