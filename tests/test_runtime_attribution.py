from __future__ import annotations

import hashlib
import json

from vre.core.models import ComponentFingerprint, SBOMDocumentMetadata
from vre.core.runtime_attribution import derive_runtime_component_attributions
from vre.input.docker import parse_docker_inspect_json
from vre.input.docker_image import parse_docker_image_inspect_json


MANIFEST = "sha256:" + "b" * 64
CONFIG = "sha256:" + "a" * 64
CONTAINER = "c" * 64


def _sbom(*digests: str) -> SBOMDocumentMetadata:
    return SBOMDocumentMetadata(
        format="cyclonedx",
        image_digests=list(digests),
        raw={"source_sha256": "sbom-artifact-sha"},
    )


def _images(repo_digests: list[str] | None = None):
    payload = [{
        "Id": CONFIG,
        "RepoDigests": repo_digests if repo_digests is not None else [
            f"registry.example.test/team/api@{MANIFEST}"
        ],
        "RepoTags": ["registry.example.test/team/api:latest"],
    }]
    return parse_docker_image_inspect_json(json.dumps(payload))


def _containers(*, state: str = "running", image: str = CONFIG):
    payload = [{
        "Id": CONTAINER,
        "Image": image,
        "Config": {"Image": "registry.example.test/team/api:latest"},
        "State": {"Status": state},
    }]
    return parse_docker_inspect_json(json.dumps(payload))


def _component():
    return ComponentFingerprint(
        bom_ref="pkg-ref-1", name="openssl", version="3.0.2",
        purl="pkg:deb/debian/openssl@3.0.2", ecosystem="Debian",
        source_format="cyclonedx",
    )


def test_exact_manifest_config_and_running_container_create_attribution():
    result = derive_runtime_component_attributions(
        _sbom(MANIFEST), [_component()], _images(), _containers()
    )
    assert len(result) == 1
    item = result[0]
    assert item.manifest_digest == MANIFEST
    assert item.image_config_digest == CONFIG
    assert item.container_id == CONTAINER
    assert item.component_ref == "pkg-ref-1"
    assert item.evidence_chain[0] == "sbom_document.image_digests"


def test_mutable_tags_and_requested_image_reference_do_not_create_attribution():
    result = derive_runtime_component_attributions(
        _sbom("registry.example.test/team/api:latest"),
        [_component()], _images(), _containers()
    )
    assert result == []


def test_non_running_container_is_not_attributed():
    result = derive_runtime_component_attributions(
        _sbom(MANIFEST), [_component()], _images(), _containers(state="exited")
    )
    assert result == []


def test_manifest_digest_must_match_exactly():
    result = derive_runtime_component_attributions(
        _sbom("sha256:" + "d" * 64), [_component()], _images(), _containers()
    )
    assert result == []


def test_container_config_id_must_match_image_inventory():
    result = derive_runtime_component_attributions(
        _sbom(MANIFEST), [_component()], _images(), _containers(image="sha256:" + "e" * 64)
    )
    assert result == []


def test_image_inventory_digest_is_rechecked_before_join():
    inventory = _images()
    inventory.source_sha256 = "0" * 64
    try:
        derive_runtime_component_attributions(
            _sbom(MANIFEST), [_component()], inventory, _containers()
        )
    except ValueError as exc:
        assert "digest verification" in str(exc)
    else:
        raise AssertionError("tampered image inventory must be rejected")


def test_container_inventory_digest_is_rechecked_before_join():
    inventory = _containers()
    inventory.source_sha256 = "0" * 64
    try:
        derive_runtime_component_attributions(
            _sbom(MANIFEST), [_component()], _images(), inventory
        )
    except ValueError as exc:
        assert "digest verification" in str(exc)
    else:
        raise AssertionError("tampered container inventory must be rejected")
