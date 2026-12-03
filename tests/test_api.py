from fastapi.testclient import TestClient

from vre.api.app import app

client = TestClient(app)


def test_health() -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_parse_endpoint_accepts_pasted_nmap_output() -> None:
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
