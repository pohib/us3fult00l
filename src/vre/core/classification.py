"""Evidence-backed asset classification without mutating inventory records."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from vre.core.assets import AssetConfidence, AssetObservationRecord, AssetRecord

ClassificationCategory = Literal[
    "asset_kind", "domain", "platform", "technology", "role"
]
ClassificationStatus = Literal["classified", "conflicting", "insufficient_evidence"]

_ASSET_DOMAINS: dict[str, str] = {
    "ip_address": "network",
    "hostname": "network",
    "domain": "network",
    "network": "network",
    "network_service": "network",
    "url": "web_api",
    "application": "web_api",
    "host": "endpoint",
    "cloud_resource": "cloud",
    "software_component": "software_supply_chain",
    "sbom_document": "software_supply_chain",
    "container_instance": "container",
    "container_image": "container",
    "oci_image": "container",
    "k8s_cluster": "kubernetes",
    "k8s_node": "kubernetes",
    "k8s_namespace": "kubernetes",
    "k8s_workload": "kubernetes",
    "k8s_pod": "kubernetes",
    "k8s_service": "kubernetes",
    "k8s_rbac_role": "kubernetes",
    "k8s_rbac_binding": "kubernetes",
    "k8s_service_account": "kubernetes",
    "k8s_principal": "kubernetes",
    "mobile": "mobile",
    "mobile_application": "mobile",
    "mobile_device": "mobile",
    "wifi": "wireless",
    "wireless": "wireless",
    "bluetooth": "wireless",
    "wireless_access_point": "wireless",
    "endpoint": "endpoint",
    "linux_host": "endpoint",
    "windows_host": "endpoint",
    "cloud": "cloud",
    "cloud_account": "cloud",
    "container": "containers",
    "container_runtime": "containers",
    "database": "database",
    "database_instance": "database",
    "iot": "iot_firmware",
    "iot_device": "iot_firmware",
    "firmware": "iot_firmware",
    "firmware_image": "iot_firmware",
    "network_appliance": "network_appliance",
    "manual": "manual",
    "manual_evidence": "manual",
}

# The matching vocabulary is intentionally conservative: generic ports and
# ambiguous service labels do not establish a product or platform.
_SUPPORTED_OBSERVATION_DOMAINS = frozenset({
    "network",
    "web_api",
    "endpoint",
    "cloud",
    "containers",
    "container",
    "kubernetes",
    "database",
    "mobile",
    "wireless",
    "iot_firmware",
    "network_appliance",
    "software_supply_chain",
    "manual",
})


_SERVICE_RULES: tuple[tuple[str, tuple[str, ...], str, str], ...] = (
    ("nginx", ("nginx",), "web_server", "web_api"),
    ("apache_http_server", ("apache httpd", "apache/"), "web_server", "web_api"),
    ("microsoft_iis", ("microsoft iis", "internet information services"), "web_server", "web_api"),
    ("caddy", ("caddy",), "web_server", "web_api"),
    ("apache_tomcat", ("apache tomcat", "tomcat"), "application_server", "web_api"),
    ("postgresql", ("postgresql", "postgres"), "database", "data_store"),
    ("mysql", ("mysql",), "database", "data_store"),
    ("mariadb", ("mariadb",), "database", "data_store"),
    ("microsoft_sql_server", ("microsoft sql server", "ms-sql", "mssql"), "database", "data_store"),
    ("oracle_database", ("oracle database", "oracle tns"), "database", "data_store"),
    ("mongodb", ("mongodb", "mongo db"), "database", "data_store"),
    ("redis", ("redis",), "key_value_store", "data_store"),
    ("elasticsearch", ("elasticsearch",), "search_engine", "data_store"),
    ("openssh", ("openssh",), "remote_access", "remote_access"),
    ("kubernetes_api", ("kube-apiserver", "kubernetes api"), "orchestration_api", "kubernetes"),
    ("docker_engine", ("docker engine", "docker api"), "container_runtime", "container"),
)


class AssetClassificationClaim(BaseModel):
    """One reproducible classification claim tied to its source observation."""

    claim_id: str = Field(min_length=64, max_length=64)
    category: ClassificationCategory
    value: str = Field(min_length=1, max_length=128)
    confidence: AssetConfidence
    rule_id: str = Field(min_length=1, max_length=128)
    source: str = Field(min_length=1, max_length=128)
    source_ref: str | None = Field(default=None, max_length=512)
    observation_id: str | None = Field(default=None, max_length=36)
    observed_at: datetime | None = None
    evidence: dict[str, object] = Field(default_factory=dict)


class AssetClassificationConflict(BaseModel):
    """Mutually exclusive classification claims that must remain visible."""

    category: ClassificationCategory
    values: list[str]
    claim_ids: list[str]
    reason: str


class AssetClassificationResult(BaseModel):
    """Read-only classification projection for one asset in one engagement."""

    asset_id: str
    engagement_id: str
    status: ClassificationStatus
    claims: list[AssetClassificationClaim] = Field(default_factory=list)
    conflicts: list[AssetClassificationConflict] = Field(default_factory=list)
    evaluated_observation_count: int = Field(ge=0)
    latest_observed_at: datetime | None = None


def _mapping(value: object) -> dict[str, object]:
    if isinstance(value, Mapping):
        return dict(value)
    model_dump = getattr(value, "model_dump", None)
    if callable(model_dump):
        dumped = model_dump(mode="json")
        return dumped if isinstance(dumped, dict) else {}
    return {}


def _timestamp(value: object) -> datetime | None:
    if isinstance(value, datetime):
        return value
    if isinstance(value, str):
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    return None


def _confidence(value: object) -> AssetConfidence:
    if value in {"high", "medium", "low", "unverified"}:
        return value
    return "unverified"


def _platform(value: str) -> str | None:
    normalized = value.casefold()
    if re.search(r"\b(windows|win32|win64)\b", normalized):
        return "windows"
    if re.search(r"\b(linux|ubuntu|debian|fedora|centos|red hat|rhel|alpine|kali)\b", normalized):
        return "linux"
    if re.search(r"\b(freebsd|openbsd|netbsd)\b", normalized):
        return "bsd"
    if re.search(r"\b(macos|mac os|darwin)\b", normalized):
        return "macos"
    if re.search(r"\b(solaris|sunos)\b", normalized):
        return "solaris"
    return None


def _claim(
    *,
    engagement_id: str,
    asset_id: str,
    category: ClassificationCategory,
    value: str,
    confidence: AssetConfidence,
    rule_id: str,
    source: str,
    source_ref: str | None,
    observation_id: str | None,
    observed_at: datetime | None,
    evidence: Mapping[str, object],
) -> AssetClassificationClaim:
    identity = {
        "engagement_id": engagement_id,
        "asset_id": asset_id,
        "category": category,
        "value": value,
        "rule_id": rule_id,
        "source": source,
        "source_ref": source_ref,
        "observation_id": observation_id,
        "observed_at": observed_at.isoformat() if observed_at else None,
        "evidence": dict(evidence),
    }
    claim_id = hashlib.sha256(
        json.dumps(identity, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8")
    ).hexdigest()
    return AssetClassificationClaim(
        claim_id=claim_id,
        category=category,
        value=value,
        confidence=confidence,
        rule_id=rule_id,
        source=source,
        source_ref=source_ref,
        observation_id=observation_id,
        observed_at=observed_at,
        evidence=dict(evidence),
    )


def classify_asset(
    *,
    asset: AssetRecord | Mapping[str, object],
    engagement_id: str,
    observations: Sequence[AssetObservationRecord | Mapping[str, object]],
) -> AssetClassificationResult:
    """Classify one engagement's asset observations while preserving conflicts.

    The caller must pass observations loaded for the selected engagement.
    Records for another asset or engagement are ignored. The function is a
    deterministic, read-only projection; it never changes inventory or evidence.
    """
    asset_data = _mapping(asset)
    if isinstance(asset_data.get("asset"), Mapping):
        asset_data = dict(asset_data["asset"])
    asset_id = str(asset_data.get("asset_id") or "")
    asset_type = str(asset_data.get("asset_type") or "")
    if not asset_id or not engagement_id:
        raise ValueError("Asset and engagement identifiers are required.")
    if not asset_type:
        raise ValueError("Asset type is required.")

    claims: list[AssetClassificationClaim] = []
    claims.append(_claim(
        engagement_id=engagement_id,
        asset_id=asset_id,
        category="asset_kind",
        value=asset_type,
        confidence="high",
        rule_id="asset.identity_type",
        source="asset_registry",
        source_ref=f"asset:{asset_id}",
        observation_id=None,
        observed_at=_timestamp(asset_data.get("created_at")),
        evidence={"canonical_value": str(asset_data.get("canonical_value") or "")},
    ))
    asset_domain = _ASSET_DOMAINS.get(asset_type)
    if asset_domain:
        claims.append(_claim(
            engagement_id=engagement_id,
            asset_id=asset_id,
            category="domain",
            value=asset_domain,
            confidence="high",
            rule_id="asset.type_domain",
            source="asset_registry",
            source_ref=f"asset:{asset_id}",
            observation_id=None,
            observed_at=_timestamp(asset_data.get("created_at")),
            evidence={"asset_type": asset_type},
        ))

    relevant: list[dict[str, object]] = []
    for item in observations:
        record = _mapping(item)
        if (
            str(record.get("asset_id") or "") != asset_id
            or str(record.get("engagement_id") or "") != engagement_id
        ):
            continue
        relevant.append(record)

    def emit(
        record: Mapping[str, object],
        *,
        category: ClassificationCategory,
        value: str,
        rule_id: str,
        evidence: Mapping[str, object],
        confidence_override: AssetConfidence | None = None,
    ) -> None:
        claims.append(_claim(
            engagement_id=engagement_id,
            asset_id=asset_id,
            category=category,
            value=value,
            confidence=confidence_override or _confidence(record.get("confidence")),
            rule_id=rule_id,
            source=str(record.get("source") or "unknown"),
            source_ref=(
                str(record["source_ref"]) if record.get("source_ref") is not None else None
            ),
            observation_id=(
                str(record["observation_id"])
                if record.get("observation_id") is not None else None
            ),
            observed_at=_timestamp(record.get("observed_at")),
            evidence=evidence,
        ))

    for record in relevant:
        details = record.get("details")
        if not isinstance(details, Mapping):
            continue
        observed_domain = details.get("asset_domain")
        if (
            asset_domain is None
            and isinstance(observed_domain, str)
            and observed_domain in _SUPPORTED_OBSERVATION_DOMAINS
        ):
            emit(
                record,
                category="domain",
                value=observed_domain,
                rule_id="inventory.explicit_asset_domain",
                evidence={
                    "field": "asset_domain",
                    "value": observed_domain,
                },
            )
        host = details.get("host")
        if isinstance(host, Mapping):
            os_matches = host.get("os_matches", [])
            if isinstance(os_matches, list):
                for match in os_matches:
                    if not isinstance(match, str):
                        continue
                    platform = _platform(match)
                    if platform:
                        emit(
                            record,
                            category="platform",
                            value=platform,
                            rule_id="network.host_os_match",
                            evidence={"field": "host.os_matches", "value": match},
                        )

        platform_values = [
            details.get(key) for key in ("platform", "os", "operating_system")
        ]
        for raw_platform in platform_values:
            if isinstance(raw_platform, str):
                platform = _platform(raw_platform)
                if platform:
                    emit(
                        record,
                        category="platform",
                        value=platform,
                        rule_id="inventory.platform_hint",
                        evidence={"field": "platform_metadata", "value": raw_platform},
                    )

        services = details.get("services", [])
        if isinstance(services, list):
            for service in services:
                if not isinstance(service, Mapping):
                    continue
                text_fields = [
                    service.get(key) for key in (
                        "service", "product", "version", "extra_info", "identity_hints", "cpe"
                    )
                ]
                fingerprint_text = " ".join(
                    str(value) for value in text_fields if value is not None
                ).casefold()
                service_evidence = {
                    key: service[key]
                    for key in ("service", "product", "version", "port", "protocol", "cpe")
                    if key in service
                }
                for technology, tokens, role, domain in _SERVICE_RULES:
                    if any(token in fingerprint_text for token in tokens):
                        emit(
                            record,
                            category="technology",
                            value=technology,
                            rule_id=f"service.product.{technology}",
                            evidence=service_evidence,
                        )
                        emit(
                            record,
                            category="role",
                            value=role,
                            rule_id=f"service.role.{role}",
                            evidence=service_evidence,
                        )
                        emit(
                            record,
                            category="domain",
                            value=domain,
                            rule_id=f"service.domain.{domain}",
                            evidence=service_evidence,
                        )

        component = details.get("component")
        if isinstance(component, Mapping):
            name = component.get("name")
            if isinstance(name, str) and name.strip():
                emit(
                    record,
                    category="technology",
                    value=re.sub(r"[^a-z0-9_.+-]+", "-", name.casefold()).strip("-")[:128],
                    rule_id="sbom.component_identity",
                    evidence={
                        key: component[key]
                        for key in ("name", "version", "purl", "ecosystem", "source_format")
                        if key in component
                    },
                )
            ecosystem = component.get("ecosystem")
            if isinstance(ecosystem, str) and ecosystem.strip():
                emit(
                    record,
                    category="domain",
                    value="software_supply_chain",
                    rule_id="sbom.component_ecosystem",
                    evidence={"ecosystem": ecosystem, "purl": component.get("purl")},
                )

    claims.sort(key=lambda item: (
        item.category, item.value, item.source, item.source_ref or "",
        item.observation_id or "", item.claim_id,
    ))
    platform_claims = [item for item in claims if item.category == "platform"]
    platform_values = sorted({item.value for item in platform_claims})
    conflicts: list[AssetClassificationConflict] = []
    if len(platform_values) > 1:
        conflicts.append(AssetClassificationConflict(
            category="platform",
            values=platform_values,
            claim_ids=sorted(item.claim_id for item in platform_claims),
            reason=(
                "Observations disagree on the asset platform. Preserve each source "
                "claim and review asset identity or observation context."
            ),
        ))
    conflicts.sort(key=lambda item: (item.category, item.values))
    latest = max(
        (
            timestamp for record in relevant
            if (timestamp := _timestamp(record.get("observed_at"))) is not None
        ),
        default=None,
    )
    has_evidence_claims = any(item.observation_id is not None for item in claims)
    status: ClassificationStatus = (
        "conflicting" if conflicts
        else "classified" if has_evidence_claims
        else "insufficient_evidence"
    )
    return AssetClassificationResult(
        asset_id=asset_id,
        engagement_id=engagement_id,
        status=status,
        claims=claims,
        conflicts=conflicts,
        evaluated_observation_count=len(relevant),
        latest_observed_at=latest,
    )
