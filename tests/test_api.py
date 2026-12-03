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
