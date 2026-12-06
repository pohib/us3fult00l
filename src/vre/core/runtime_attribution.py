"""Evidence-backed SBOM to running Docker container attribution."""

from __future__ import annotations

import hashlib
import re
from typing import Literal

from pydantic import BaseModel

from vre.core.exceptions import ScanParseError
from vre.core.models import ComponentFingerprint, SBOMDocumentMetadata
from vre.input.docker import DockerInventory
from vre.input.docker_image import DockerImageInventory
from vre.input.oci import parse_oci_image_reference

_DIGEST_ONLY = re.compile(r"^sha256:[a-fA-F0-9]{64}$")


class RuntimeComponentAttribution(BaseModel):
    """Derived association; every hop is tied to immutable source evidence."""

    status: Literal["attributed"] = "attributed"
    component_ref: str
    component_name: str
    component_version: str | None = None
    component_purl: str | None = None
    manifest_digest: str
    image_config_digest: str
    container_id: str
    image_inventory_sha256: str
    container_inventory_sha256: str
    evidence_chain: list[str]


def _verified_source_digest(source_sha256: str, source_content: str) -> bool:
    return hashlib.sha256(source_content.encode("utf-8")).hexdigest() == source_sha256


def _manifest_digest(value: str) -> str | None:
    candidate = value.strip()
    if _DIGEST_ONLY.fullmatch(candidate):
        return candidate.lower()
    try:
        parsed = parse_oci_image_reference(candidate, require_digest=True)
    except ScanParseError:
        return None
    if parsed.tag is not None:
        return None
    return parsed.digest


def _component_ref(component: ComponentFingerprint) -> str:
    return (
        component.bom_ref
        or component.spdx_id
        or "|".join((component.purl or "", component.name, component.version or ""))
    )


def _derive_runtime_component_attributions_from_verified_sources(
    sbom_document: SBOMDocumentMetadata,
    components: list[ComponentFingerprint],
    image_inventory: DockerImageInventory,
    container_inventory: DockerInventory,
    *,
    image_inventory_sha256: str,
    container_inventory_sha256: str,
) -> list[RuntimeComponentAttribution]:
    """Resolve inventories whose source provenance was verified by the storage boundary.

    This internal entry point must only be called after storage has checked the
    content-addressed normalized artifacts and their import records.
    """
    if not components:
        return []

    sbom_digests = {
        digest
        for value in sbom_document.image_digests
        if (digest := _manifest_digest(value)) is not None
    }
    if not sbom_digests:
        return []

    manifest_to_configs: dict[str, set[str]] = {}
    for image in image_inventory.images:
        for reference in image.repo_digests:
            digest = _manifest_digest(reference)
            if digest in sbom_digests:
                manifest_to_configs.setdefault(digest, set()).add(
                    image.image_config_digest
                )

    results: list[RuntimeComponentAttribution] = []
    seen: set[tuple[str, str, str]] = set()
    for container in container_inventory.containers:
        if container.state != "running" or not container.image_config_digest:
            continue
        matching_manifests = [
            manifest
            for manifest, config_ids in manifest_to_configs.items()
            if container.image_config_digest in config_ids
        ]
        for manifest in matching_manifests:
            for component in components:
                component_ref = _component_ref(component)
                key = (manifest, container.container_id, component_ref)
                if key in seen:
                    continue
                seen.add(key)
                results.append(RuntimeComponentAttribution(
                    component_ref=component_ref,
                    component_name=component.name,
                    component_version=component.version,
                    component_purl=component.purl,
                    manifest_digest=manifest,
                    image_config_digest=container.image_config_digest,
                    container_id=container.container_id,
                    image_inventory_sha256=image_inventory_sha256,
                    container_inventory_sha256=container_inventory_sha256,
                    evidence_chain=[
                        "sbom_document.image_digests",
                        "docker_image_inspect.RepoDigests",
                        "docker_image_inspect.Id",
                        "docker_container_inspect.Image",
                        "docker_container_inspect.State.Status=running",
                        "sbom_document.component_inventory",
                    ],
                ))
    return results


def derive_runtime_component_attributions(
    sbom_document: SBOMDocumentMetadata,
    components: list[ComponentFingerprint],
    image_inventory: DockerImageInventory,
    container_inventory: DockerInventory,
) -> list[RuntimeComponentAttribution]:
    """Join exact SBOM manifest digests to Docker config IDs and running containers.

    Raw Docker inventory source bytes are re-hashed here. Persisted imports use the
    separate internal resolver only after the storage layer verifies both the
    normalized artifact bytes and their engagement-scoped import provenance.
    """
    if not _verified_source_digest(
        image_inventory.source_sha256, image_inventory.source_content
    ):
        raise ValueError("Docker image inventory source digest verification failed.")
    if not _verified_source_digest(
        container_inventory.source_sha256, container_inventory.source_content
    ):
        raise ValueError("Docker container inventory source digest verification failed.")
    return _derive_runtime_component_attributions_from_verified_sources(
        sbom_document,
        components,
        image_inventory,
        container_inventory,
        image_inventory_sha256=image_inventory.source_sha256,
        container_inventory_sha256=container_inventory.source_sha256,
    )
