from __future__ import annotations

import hashlib
import json

import pytest

from vre.core.exceptions import ScanParseError
from vre.input.docker_image import parse_docker_image_inspect_json


def _image(**overrides: object) -> dict[str, object]:
    record: dict[str, object] = {
        "Id": "sha256:" + "a" * 64,
        "RepoTags": ["registry.example.test/api:1.4", "registry.example.test/api:stable"],
        "RepoDigests": ["registry.example.test/api@sha256:" + "b" * 64] * 2,
        "Created": "2026-12-05T20:00:00.000000000Z",
        "Os": "linux",
        "Architecture": "amd64",
        "RootFS": {"Type": "layers", "Layers": ["sha256:" + "c" * 64]},
        "Config": {"Labels": {"org.opencontainers.image.version": "1.4",
                              "release.api.token": "must-not-leak"},
                   "Env": ["TOKEN=must-not-leak"]},
    }
    record.update(overrides)
    return record


def test_docker_image_inspect_separates_config_id_manifest_digest_and_tags() -> None:
    raw = json.dumps([_image()])
    inventory = parse_docker_image_inspect_json(raw)
    assert inventory.source_sha256 == hashlib.sha256(raw.encode()).hexdigest()
    item = inventory.images[0]
    assert item.image_config_digest == "sha256:" + "a" * 64
    assert item.repo_digests == ["registry.example.test/api@sha256:" + "b" * 64]
    assert item.repo_tags == [
        "registry.example.test/api:1.4", "registry.example.test/api:stable"
    ]
    assert item.layer_digests == ["sha256:" + "c" * 64]
    assert item.labels["release.api.token"] == "[REDACTED]"
    assert "must-not-leak" not in inventory.model_dump_json()
    assert "source_content" not in inventory.model_dump()


def test_docker_image_inspect_without_repo_digests_does_not_infer_immutable_identity() -> None:
    inventory = parse_docker_image_inspect_json(json.dumps(_image(RepoDigests=[])))
    assert inventory.images[0].repo_digests == []
    assert any("no immutable RepoDigests" in warning for warning in inventory.warnings)


@pytest.mark.parametrize(
    "payload",
    [{}, {"Id": "latest"}, [{"Id": "sha256:" + "a" * 64},
                            {"Id": "sha256:" + "a" * 64}], [None]],
)
def test_docker_image_inspect_rejects_malformed_records(payload: object) -> None:
    with pytest.raises(ScanParseError):
        parse_docker_image_inspect_json(json.dumps(payload))


def test_docker_image_inspect_rejects_invalid_json_and_oversized_input() -> None:
    with pytest.raises(ScanParseError, match="Invalid Docker image inspect JSON"):
        parse_docker_image_inspect_json("{")
    with pytest.raises(ScanParseError, match="2,000,000"):
        parse_docker_image_inspect_json(" " * 2_000_001)
