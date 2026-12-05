"""Docker image inspect parser with explicit OCI manifest digest evidence."""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from vre.core.exceptions import ScanParseError
from vre.input.oci import parse_oci_image_reference

_MAX_INPUT_CHARS = 2_000_000
_MAX_IMAGES = 10_000
_IMAGE_ID = re.compile(r"^sha256:([a-fA-F0-9]{64})$")
_LAYER_ID = re.compile(r"^sha256:([a-fA-F0-9]{64})$")
_SENSITIVE = re.compile(
    r"(?:secret|token|password|credential|private|api[_-]?key|authorization|auth)",
    re.IGNORECASE,
)


class DockerImageInventoryItem(BaseModel):
    image_config_digest: str
    repo_digests: list[str] = Field(default_factory=list)
    repo_tags: list[str] = Field(default_factory=list)
    created_at: str | None = None
    operating_system: str | None = None
    architecture: str | None = None
    variant: str | None = None
    layer_digests: list[str] = Field(default_factory=list)
    labels: dict[str, str] = Field(default_factory=dict)


class DockerImageInventory(BaseModel):
    source_sha256: str
    source_content: str = Field(exclude=True, repr=False)
    images: list[DockerImageInventoryItem]
    warnings: list[str] = Field(default_factory=list)


def _mapping(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _text(value: Any, limit: int = 4096) -> str | None:
    if not isinstance(value, str):
        return None
    value = value.strip()
    return value[:limit] if value else None


def _safe_labels(value: Any) -> dict[str, str]:
    result: dict[str, str] = {}
    for key, raw_value in list(_mapping(value).items())[:256]:
        if not isinstance(key, str) or not key.strip():
            continue
        key = key.strip()[:256]
        result[key] = (
            "[REDACTED]" if _SENSITIVE.search(key) else (_text(raw_value) or "")
        )
        if not result[key]:
            result.pop(key)
    return result


def parse_docker_image_inspect_json(text: str) -> DockerImageInventory:
    """Parse docker image inspect output without treating tags as immutable IDs."""
    if not isinstance(text, str):
        raise ScanParseError("Docker image inspect input must be text.")
    if len(text) > _MAX_INPUT_CHARS:
        raise ScanParseError("Docker image inspect input exceeds the 2,000,000-character limit.")
    if not text.strip():
        raise ScanParseError("Docker image inspect input must not be empty.")
    try:
        payload: Any = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ScanParseError(f"Invalid Docker image inspect JSON: {exc}") from exc
    if isinstance(payload, dict) and "Id" in payload:
        records = [payload]
    elif isinstance(payload, list):
        records = payload
    else:
        raise ScanParseError("Docker image inspect JSON must be an image object or array.")
    if not records or len(records) > _MAX_IMAGES:
        raise ScanParseError("Docker image inspect must contain between 1 and 10,000 images.")

    images: list[DockerImageInventoryItem] = []
    warnings: list[str] = []
    seen: set[str] = set()
    for index, record in enumerate(records):
        if not isinstance(record, dict):
            raise ScanParseError(f"Docker image inspect record {index} must be an object.")
        raw_id = record.get("Id")
        match = _IMAGE_ID.fullmatch(raw_id) if isinstance(raw_id, str) else None
        if match is None:
            raise ScanParseError(
                f"Docker image inspect record {index} must contain a sha256 image config Id."
            )
        config_id = "sha256:" + match.group(1).lower()
        if config_id in seen:
            raise ScanParseError(f"Docker image inspect contains duplicate image Id {config_id}.")
        seen.add(config_id)

        repo_digests: list[str] = []
        raw_digests = record.get("RepoDigests")
        if isinstance(raw_digests, list):
            for value in raw_digests[:128]:
                if not isinstance(value, str):
                    warnings.append(f"Image {config_id} has a non-text RepoDigest entry.")
                    continue
                try:
                    parsed = parse_oci_image_reference(value, require_digest=True)
                except ScanParseError:
                    warnings.append(f"Image {config_id} has an invalid RepoDigest entry.")
                    continue
                if parsed.tag is not None or parsed.canonical_digest_reference is None:
                    warnings.append(f"Image {config_id} has a non-canonical RepoDigest entry.")
                    continue
                if parsed.canonical_digest_reference not in repo_digests:
                    repo_digests.append(parsed.canonical_digest_reference)
        if not repo_digests:
            warnings.append(f"Image {config_id} has no immutable RepoDigests.")

        repo_tags: list[str] = []
        raw_tags = record.get("RepoTags")
        if isinstance(raw_tags, list):
            for value in raw_tags[:128]:
                candidate = _text(value, 512)
                if not candidate:
                    continue
                try:
                    parsed = parse_oci_image_reference(candidate)
                except ScanParseError:
                    warnings.append(f"Image {config_id} has an invalid RepoTag entry.")
                    continue
                if parsed.digest is None and parsed.tag is not None and candidate not in repo_tags:
                    repo_tags.append(candidate)

        created_at = _text(record.get("Created"), 64)
        if created_at:
            try:
                datetime.fromisoformat(created_at.replace("Z", "+00:00"))
            except ValueError:
                warnings.append(f"Image {config_id} has an invalid Created timestamp.")
                created_at = None

        rootfs = _mapping(record.get("RootFS"))
        layer_digests: list[str] = []
        raw_layers = rootfs.get("Layers")
        if isinstance(raw_layers, list):
            for value in raw_layers[:2048]:
                layer_match = _LAYER_ID.fullmatch(value) if isinstance(value, str) else None
                if layer_match is None:
                    warnings.append(
                        f"Image {config_id} has an invalid root filesystem layer digest."
                    )
                    continue
                layer_id = "sha256:" + layer_match.group(1).lower()
                if layer_id not in layer_digests:
                    layer_digests.append(layer_id)

        config = _mapping(record.get("Config"))
        images.append(DockerImageInventoryItem(
            image_config_digest=config_id,
            repo_digests=repo_digests,
            repo_tags=repo_tags,
            created_at=created_at,
            operating_system=_text(record.get("Os"), 64),
            architecture=_text(record.get("Architecture"), 64),
            variant=_text(record.get("Variant"), 64),
            layer_digests=layer_digests,
            labels=_safe_labels(config.get("Labels")),
        ))

    return DockerImageInventory(
        source_sha256=hashlib.sha256(text.encode("utf-8")).hexdigest(),
        source_content=text,
        images=images,
        warnings=warnings,
    )
