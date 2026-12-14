from __future__ import annotations

import hashlib
import json

import pytest

from vre.core.exceptions import ScanParseError
from vre.input.docker import parse_docker_inspect_json


def _container(**overrides: object) -> dict[str, object]:
    record: dict[str, object] = {
        "Id": "a" * 64,
        "Name": "/payments-api",
        "Created": "2026-12-05T20:00:00.000000000Z",
        "Image": "sha256:" + "b" * 64,
        "Platform": "linux",
        "State": {"Status": "running"},
        "Config": {
            "Image": "registry.example.test/payments/api:latest",
            "Labels": {
                "app": "payments",
                "aptt.host.id": "docker-daemon-prod-01",
                "db.password": "must-not-leak",
            },
            "Env": ["DB_PASSWORD=must-not-leak"],
        },
        "NetworkSettings": {
            "Networks": {
                "bridge": {
                    "IPAddress": "172.18.0.4",
                    "GlobalIPv6Address": "",
                    "Aliases": ["payments-api"],
                }
            },
            "Ports": {
                "8080/tcp": [{"HostIp": "127.0.0.1", "HostPort": "18080"}]
            },
        },
        "Mounts": [
            {
                "Type": "bind",
                "Source": "/srv/private/payments",
                "Destination": "/app/data",
                "RW": False,
            }
        ],
    }
    record.update(overrides)
    return record


def test_docker_inspect_parses_runtime_identity_without_conflating_image_fields() -> None:
    raw = json.dumps([_container()])
    inventory = parse_docker_inspect_json(raw)

    assert inventory.source_sha256 == hashlib.sha256(raw.encode()).hexdigest()
    assert inventory.source_content == raw
    assert len(inventory.containers) == 1
    item = inventory.containers[0]
    assert item.container_id == "a" * 64
    assert item.name == "payments-api"
    assert item.state == "running"
    assert item.requested_image_reference == "registry.example.test/payments/api:latest"
    assert item.image_config_digest == "sha256:" + "b" * 64
    assert item.image_config_digest != item.requested_image_reference
    assert item.explicit_host_id == "docker-daemon-prod-01"
    assert item.labels["db.password"] == "[REDACTED]"
    assert item.labels["app"] == "payments"
    assert item.networks[0]["IPAddress"] == "172.18.0.4"
    assert item.published_ports == [{
        "container_port": "8080/tcp",
        "host_port": "18080",
        "host_ip": "127.0.0.1",
    }]
    assert item.mounts == [{
        "destination": "/app/data",
        "type": "bind",
        "read_write": False,
    }]
    assert "/srv/private/payments" not in inventory.model_dump_json()
    assert "must-not-leak" not in inventory.model_dump_json()
    assert "source_content" not in inventory.model_dump()


def test_docker_inspect_accepts_single_object_and_missing_image_identifier() -> None:
    record = _container()
    record.pop("Image")
    inventory = parse_docker_inspect_json(json.dumps(record))
    assert len(inventory.containers) == 1
    assert inventory.containers[0].image_config_digest is None
    assert any("no image config identifier" in warning for warning in inventory.warnings)


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"Id": "short"},
        {"Id": "a" * 64, "Image": "latest"},
        [{"Id": "a" * 64}, {"Id": "a" * 64}],
        [None],
    ],
)
def test_docker_inspect_rejects_ambiguous_or_malformed_records(payload: object) -> None:
    with pytest.raises(ScanParseError):
        parse_docker_inspect_json(json.dumps(payload))


def test_docker_inspect_rejects_invalid_json_and_input_size() -> None:
    with pytest.raises(ScanParseError, match="Invalid Docker inspect JSON"):
        parse_docker_inspect_json("{")
    with pytest.raises(ScanParseError, match="2,000,000"):
        parse_docker_inspect_json(" " * 2_000_001)
