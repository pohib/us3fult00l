"""Docker Engine inspect JSON inventory parser.

Docker's .Image field is an image configuration ID, not an OCI registry
manifest digest. Config.Image is the requested reference and may be a mutable tag.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from vre.core.exceptions import ScanParseError

_MAX_INPUT_CHARS = 2_000_000
_MAX_CONTAINERS = 10_000
_CONTAINER_ID = re.compile(r"^[a-fA-F0-9]{64}$")
_IMAGE_CONFIG_ID = re.compile(r"^sha256:([a-fA-F0-9]{64})$")
_SENSITIVE_LABEL = re.compile(
    r"(?:secret|token|password|credential|private|api[_-]?key|authorization|auth)",
    re.IGNORECASE,
)


class DockerContainerInventoryItem(BaseModel):
    """One container as explicitly described by Docker Engine inspect."""

    container_id: str
    name: str | None = None
    created_at: str | None = None
    state: str | None = None
    requested_image_reference: str | None = None
    image_config_digest: str | None = None
    platform: str | None = None
    labels: dict[str, str] = Field(default_factory=dict)
    networks: list[dict[str, object]] = Field(default_factory=list)
    published_ports: list[dict[str, str]] = Field(default_factory=list)
    mounts: list[dict[str, object]] = Field(default_factory=list)
    explicit_host_id: str | None = None


class DockerInventory(BaseModel):
    """Bounded Docker inspect import with source provenance."""

    source_sha256: str
    source_content: str = Field(exclude=True, repr=False)
    containers: list[DockerContainerInventoryItem]
    warnings: list[str] = Field(default_factory=list)


def _mapping(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _bounded_text(value: Any, limit: int = 4096) -> str | None:
    if not isinstance(value, str):
        return None
    value = value.strip()
    return value[:limit] if value else None


def _labels(value: Any) -> dict[str, str]:
    result: dict[str, str] = {}
    for key, raw_value in list(_mapping(value).items())[:256]:
        if not isinstance(key, str) or not key.strip():
            continue
        key = key.strip()[:256]
        if _SENSITIVE_LABEL.search(key):
            result[key] = "[REDACTED]"
            continue
        text = _bounded_text(raw_value)
        if text is not None:
            result[key] = text
    return result


def _networks(value: Any) -> list[dict[str, object]]:
    result: list[dict[str, object]] = []
    for name, raw_network in list(_mapping(value).items())[:128]:
        network = _mapping(raw_network)
        item: dict[str, object] = {"name": str(name)[:256]}
        for key in ("IPAddress", "GlobalIPv6Address", "MacAddress", "NetworkID"):
            text = _bounded_text(network.get(key), 256)
            if text:
                item[key] = text
        aliases = network.get("Aliases")
        if isinstance(aliases, list):
            item["aliases"] = [
                alias[:256] for alias in aliases[:32]
                if isinstance(alias, str) and alias.strip()
            ]
        result.append(item)
    return result


def _published_ports(value: Any) -> list[dict[str, str]]:
    result: list[dict[str, str]] = []
    for container_port, bindings in list(_mapping(value).items())[:256]:
        if not isinstance(bindings, list):
            continue
        for binding in bindings[:32]:
            item = _mapping(binding)
            host_port = _bounded_text(item.get("HostPort"), 16)
            if not host_port or not host_port.isdigit():
                continue
            entry = {"container_port": str(container_port)[:32], "host_port": host_port}
            host_ip = _bounded_text(item.get("HostIp"), 64)
            if host_ip:
                entry["host_ip"] = host_ip
            result.append(entry)
    return result


def _mounts(value: Any) -> list[dict[str, object]]:
    result: list[dict[str, object]] = []
    if not isinstance(value, list):
        return result
    for raw_mount in value[:256]:
        mount = _mapping(raw_mount)
        destination = _bounded_text(mount.get("Destination"), 1024)
        if not destination:
            continue
        item: dict[str, object] = {"destination": destination}
        mount_type = _bounded_text(mount.get("Type"), 64)
        if mount_type:
            item["type"] = mount_type
        item["read_write"] = mount.get("RW") is True
        # Host Source paths are intentionally excluded from this normalized view.
        result.append(item)
    return result


def parse_docker_inspect_json(text: str) -> DockerInventory:
    """Parse one or more Docker container inspect records without host inference."""
    if not isinstance(text, str):
        raise ScanParseError("Docker inspect input must be text.")
    if len(text) > _MAX_INPUT_CHARS:
        raise ScanParseError("Docker inspect input exceeds the 2,000,000-character limit.")
    if not text.strip():
        raise ScanParseError("Docker inspect input must not be empty.")
    try:
        payload: Any = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ScanParseError(f"Invalid Docker inspect JSON: {exc}") from exc
    if isinstance(payload, dict) and "Id" in payload:
        records = [payload]
    elif isinstance(payload, list):
        records = payload
    else:
        raise ScanParseError("Docker inspect JSON must be a container object or array.")
    if not records or len(records) > _MAX_CONTAINERS:
        raise ScanParseError("Docker inspect must contain between 1 and 10,000 containers.")

    containers: list[DockerContainerInventoryItem] = []
    warnings: list[str] = []
    seen: set[str] = set()
    for index, raw_record in enumerate(records):
        if not isinstance(raw_record, dict):
            raise ScanParseError(f"Docker inspect record {index} must be an object.")
        raw_id = raw_record.get("Id")
        if not isinstance(raw_id, str) or not _CONTAINER_ID.fullmatch(raw_id):
            raise ScanParseError(
                f"Docker inspect record {index} must contain a full 64-character container Id."
            )
        container_id = raw_id.lower()
        if container_id in seen:
            raise ScanParseError(f"Docker inspect contains duplicate container Id {container_id}.")
        seen.add(container_id)

        image_config_digest = None
        raw_image_id = raw_record.get("Image")
        if raw_image_id is not None:
            if not isinstance(raw_image_id, str):
                raise ScanParseError(f"Docker inspect record {index} has an invalid Image id.")
            match = _IMAGE_CONFIG_ID.fullmatch(raw_image_id)
            if match is None:
                raise ScanParseError(
                    f"Docker inspect record {index} Image must be a sha256 image config id."
                )
            image_config_digest = "sha256:" + match.group(1).lower()
        else:
            warnings.append(f"Container {container_id} has no image config identifier.")

        config = _mapping(raw_record.get("Config"))
        labels = _labels(config.get("Labels"))
        explicit_host_id = _bounded_text(labels.get("aptt.host.id"), 256)
        if explicit_host_id == "[REDACTED]":
            explicit_host_id = None
        state = _mapping(raw_record.get("State"))
        network_settings = _mapping(raw_record.get("NetworkSettings"))
        requested_image_reference = _bounded_text(config.get("Image"), 512)
        created_at = _bounded_text(raw_record.get("Created"), 64)
        if created_at:
            try:
                datetime.fromisoformat(created_at.replace("Z", "+00:00"))
            except ValueError:
                warnings.append(f"Container {container_id} has an invalid Created timestamp.")
                created_at = None
        containers.append(
            DockerContainerInventoryItem(
                container_id=container_id,
                name=(_bounded_text(raw_record.get("Name"), 256) or "").lstrip("/") or None,
                created_at=created_at,
                state=_bounded_text(state.get("Status"), 64),
                requested_image_reference=requested_image_reference,
                image_config_digest=image_config_digest,
                platform=_bounded_text(raw_record.get("Platform"), 64),
                labels=labels,
                networks=_networks(network_settings.get("Networks")),
                published_ports=_published_ports(network_settings.get("Ports")),
                mounts=_mounts(raw_record.get("Mounts")),
                explicit_host_id=explicit_host_id,
            )
        )

    return DockerInventory(
        source_sha256=hashlib.sha256(text.encode("utf-8")).hexdigest(),
        source_content=text,
        containers=containers,
        warnings=warnings,
    )
