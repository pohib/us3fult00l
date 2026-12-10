from __future__ import annotations

from fastapi.testclient import TestClient

from vre.api.app import app

client = TestClient(app, client=("127.0.0.1", 50123))


def test_poc_api_creates_revision_and_persists_non_executing_validation() -> None:
    created = client.post(
        "/v1/pocs",
        json={
            "title": "API diagnostic probe",
            "purpose": "Validate response metadata without changing state.",
            "origin": "user_authored",
            "language": "python",
            "source_code": "def check(response):\n    return response.status_code == 200\n",
            "author": "api-test",
        },
    )
    assert created.status_code == 200
    payload = created.json()
    poc_id = payload["poc"]["poc_id"]
    assert payload["revision"]["revision_number"] == 1

    validation = client.post(f"/v1/pocs/{poc_id}/validate")
    assert validation.status_code == 200
    assert validation.json()["status"] == "passed"

    details = client.get(f"/v1/pocs/{poc_id}")
    assert details.status_code == 200
    assert len(details.json()["revisions"]) == 1
    assert len(details.json()["validations"]) == 1
