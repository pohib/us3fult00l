"""Project-level asset identities and engagement-scoped observations."""

from __future__ import annotations

import ipaddress
from datetime import UTC, datetime
from typing import Literal
from urllib.parse import urlsplit, urlunsplit
from uuid import uuid4

from pydantic import BaseModel, Field

AssetType = Literal[
    "ip_address",
    "hostname",
    "domain",
    "network",
    "url",
    "application",
    "network_service",
    "cloud_resource",
    "device",
    "software_component",
    "host",
    "container_instance",
    "container_image",
    "oci_image",
    "sbom_document",
    "k8s_cluster",
    "k8s_node",
    "k8s_namespace",
    "k8s_workload",
    "k8s_pod",
    "k8s_service",
    "k8s_rbac_role",
    "k8s_rbac_binding",
    "k8s_service_account",
    "k8s_principal",
]
AssetConfidence = Literal["high", "medium", "low", "unverified"]


def normalize_asset_value(asset_type: AssetType, value: str) -> str:
    """Return a stable identity key without merging distinct asset classes."""
    if asset_type not in {
        "ip_address", "hostname", "domain", "network", "url",
        "application", "network_service", "cloud_resource", "device", "software_component", "host",
        "container_instance", "container_image", "oci_image", "sbom_document",
        "k8s_cluster", "k8s_node", "k8s_namespace", "k8s_workload", "k8s_pod",
        "k8s_service", "k8s_rbac_role", "k8s_rbac_binding",
        "k8s_service_account", "k8s_principal",
    }:
        raise ValueError("Unsupported asset type.")
    candidate = value.strip()
    if not candidate:
        raise ValueError("Asset value cannot be empty.")

    if asset_type == "ip_address":
        try:
            return ipaddress.ip_address(candidate).compressed
        except ValueError as exc:
            raise ValueError("Asset value must be a valid IP address.") from exc

    if asset_type == "network":
        try:
            return str(ipaddress.ip_network(candidate, strict=False))
        except ValueError as exc:
            raise ValueError("Asset value must be a valid IP network.") from exc

    if asset_type in {"hostname", "domain"}:
        candidate = candidate.rstrip(".")
        try:
            normalized = candidate.encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise ValueError("Asset hostname/domain is invalid.") from exc
        if len(normalized) > 253 or not normalized or any(
            not label or len(label) > 63 for label in normalized.split(".")
        ):
            raise ValueError("Asset hostname/domain is invalid.")
        return normalized

    if asset_type == "url":
        parsed = urlsplit(candidate)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            raise ValueError("URL assets must use HTTP or HTTPS and include a hostname.")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("URL assets must not contain embedded credentials.")
        try:
            hostname = parsed.hostname.encode("idna").decode("ascii").lower()
            port = parsed.port
        except (UnicodeError, ValueError) as exc:
            raise ValueError("Asset URL authority is invalid.") from exc
        host = f"[{hostname}]" if ":" in hostname else hostname
        default_port = 443 if parsed.scheme.lower() == "https" else 80
        netloc = f"{host}:{port}" if port is not None and port != default_port else host
        path = parsed.path or "/"
        return urlunsplit((parsed.scheme.lower(), netloc, path, parsed.query, ""))

    if len(candidate) > 2048:
        raise ValueError("Asset value cannot exceed 2048 characters.")
    return candidate


class AssetRecord(BaseModel):
    """Stable project-level identity; engagement evidence is stored separately."""

    asset_id: str = Field(default_factory=lambda: str(uuid4()), min_length=36, max_length=36)
    project_id: str = Field(min_length=36, max_length=36)
    asset_type: AssetType
    canonical_value: str = Field(min_length=1, max_length=2048)
    display_name: str | None = Field(default=None, max_length=256)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class AssetObservationRecord(BaseModel):
    """Engagement-scoped observation that preserves collection provenance."""

    observation_id: str = Field(default_factory=lambda: str(uuid4()), min_length=36, max_length=36)
    engagement_id: str = Field(min_length=36, max_length=36)
    asset_id: str = Field(min_length=36, max_length=36)
    source: str = Field(min_length=1, max_length=128)
    source_ref: str | None = Field(default=None, max_length=512)
    confidence: AssetConfidence = "medium"
    details: dict[str, object] = Field(default_factory=dict)
    observed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    created_by: str = Field(default="operator", min_length=1, max_length=256)


AssetRelationshipType = Literal[
    "contains_component",
    "runs_component",
    "serves_application",
    "hosts_service",
    "depends_on",
    "runs_image",
    "runs_on_host",
    "has_manifest",
    "describes_image",
    "contains_node",
    "contains_namespace",
    "contains_resource",
    "owns_workload",
    "manages_pod",
    "schedules_pod",
    "selects_pod",
    "routes_to_pod",
    "binds_subject",
    "grants_role",
    "uses_service_account",
    "resolves_to",
    "aliases_to",
    "mail_routes_to",
    "uses_nameserver",
    "advertises_service",
]


class AssetRelationshipRecord(BaseModel):
    """Engagement-scoped, evidence-backed relationship between two asset identities."""

    relationship_id: str = Field(default_factory=lambda: str(uuid4()), min_length=36, max_length=36)
    engagement_id: str = Field(min_length=36, max_length=36)
    source_asset_id: str = Field(min_length=36, max_length=36)
    target_asset_id: str = Field(min_length=36, max_length=36)
    relationship_type: AssetRelationshipType
    source: str = Field(min_length=1, max_length=128)
    source_ref: str = Field(min_length=1, max_length=512)
    confidence: AssetConfidence = "medium"
    evidence: dict[str, object] = Field(default_factory=dict)
    observed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    created_by: str = Field(default="operator", min_length=1, max_length=256)
