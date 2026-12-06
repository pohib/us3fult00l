"""Resolve persisted evidence records into trusted Core prerequisite evidence."""

from __future__ import annotations

import hashlib
import ipaddress
from collections.abc import Callable, Mapping, Sequence


def resolve_core_evidence_sources(
    engagement_id: str,
    sources: Sequence[Mapping[str, object]],
    *,
    load_kubernetes_analysis: Callable[[str, str], dict[str, object] | None],
    load_sbom_document: Callable[[str, int], dict[str, object] | None] | None = None,
    load_network_report: Callable[[str, int], dict[str, object] | None] | None = None,
) -> dict[str, dict[str, object]]:
    """Resolve immutable Kubernetes analysis records within one engagement.

    The storage loader enforces engagement ownership and verifies the stored
    analysis digest. Raw source digests remain ingestion provenance; they are
    not recomputed because raw source documents are not stored in this history.
    """
    resolved: dict[str, dict[str, object]] = {}
    seen: set[tuple[str, str]] = set()
    for source in sources:
        source_type = source.get("source_type")
        source_id = source.get("source_id")
        if not isinstance(source_id, str) or not source_id.strip():
            raise ValueError("Core evidence sources require a source_id.")
        if source_type == "network_report_artifact":
            if load_network_report is None or not source_id.isdecimal():
                raise ValueError("Network evidence requires a valid engagement report ID.")
            report_id = int(source_id)
            identity = (str(source_type), str(report_id))
            if identity in seen:
                continue
            seen.add(identity)
            record = load_network_report(engagement_id, report_id)
            if record is None:
                raise ValueError("Network report evidence was not found in this engagement.")
            content = record.get("content")
            digest = record.get("sha256")
            report = record.get("report")
            if (
                record.get("engagement_id") != engagement_id
                or record.get("report_id") != report_id
                or not isinstance(content, bytes)
                or not _is_sha256(digest)
                or hashlib.sha256(content).hexdigest() != digest
                or record.get("size_bytes") != len(content)
                or not isinstance(report, dict)
                or report.get("source_sha256") != digest
            ):
                raise ValueError(
                    "Network report evidence failed ownership or integrity validation."
                )
            if report.get("parser") not in {
                "nmap", "nmap_text", "nmap_xml", "nmap_grepable", "masscan_json", "json"
            }:
                raise ValueError("Network report evidence uses an unsupported scanner format.")
            services = report.get("services")
            hosts = report.get("hosts")
            if (
                not isinstance(services, list)
                or not isinstance(hosts, list)
                or (not services and not hosts)
                or not all(isinstance(item, dict) for item in services)
                or not all(isinstance(item, dict) for item in hosts)
            ):
                raise ValueError(
                    "Network report evidence has no valid normalized host/service inventory."
                )
            host_identity_groups: list[set[str]] = []
            for host in hosts:
                aliases = {
                    value.strip()
                    for value in (host.get("address"), host.get("hostname"))
                    if isinstance(value, str) and value.strip()
                }
                if aliases:
                    host_identity_groups.append(aliases)
            for service in services:
                fingerprint = service.get("fingerprint")
                service_record = fingerprint if isinstance(fingerprint, dict) else service
                value = service_record.get("host")
                if isinstance(value, str) and value.strip():
                    normalized_host = value.strip()
                    matching_group = next(
                        (group for group in host_identity_groups if normalized_host in group),
                        None,
                    )
                    if matching_group is None:
                        host_identity_groups.append({normalized_host})
            if not host_identity_groups:
                raise ValueError("Network report evidence has no target-bound host identity.")
            expected_target = source.get("target")
            if not isinstance(expected_target, str) or not expected_target.strip():
                raise ValueError("Network report evidence requires an explicit target context.")
            target = expected_target.strip()
            try:
                if "/" in target:
                    network = ipaddress.ip_network(target, strict=False)
                    matched = all(
                        any(ipaddress.ip_address(alias) in network for alias in aliases)
                        for aliases in host_identity_groups
                    )
                else:
                    address = ipaddress.ip_address(target)
                    matched = all(
                        any(ipaddress.ip_address(alias) == address for alias in aliases)
                        for aliases in host_identity_groups
                    )
            except ValueError:
                normalized_target = target.rstrip(".").casefold()
                matched = all(
                    normalized_target in {
                        alias.rstrip(".").casefold() for alias in aliases
                    }
                    for aliases in host_identity_groups
                )
            if not matched:
                raise ValueError(
                    "Network report target does not match the selected operation target."
                )
            provenance = {
                "source_type": "network_report_artifact",
                "source_id": str(report_id),
                "source_ref": f"report:{report_id}",
                "engagement_id": engagement_id,
                "target": target,
                "artifact_sha256": digest,
                "artifact_size_bytes": len(content),
                "media_type": record.get("media_type"),
                "source_name": record.get("source_name"),
                "parser": report.get("parser"),
                "host_count": len(hosts),
                "service_count": len(services),
                "integrity_verified": True,
                "ownership_verified": True,
                "target_binding_verified": True,
            }
            if hosts:
                item = resolved.setdefault(
                    "network.hosts", {"resolver": "engagement_network_report", "sources": []}
                )
                item["sources"].append(dict(provenance))
            if services:
                item = resolved.setdefault(
                    "network.services", {"resolver": "engagement_network_report", "sources": []}
                )
                item["sources"].append(dict(provenance))
            continue
        if source_type == "sbom_report_artifact":
            if load_sbom_document is None or not source_id.isdecimal():
                raise ValueError("SBOM evidence requires a valid engagement report ID.")
            report_id = int(source_id)
            identity = (str(source_type), str(report_id))
            if identity in seen:
                continue
            seen.add(identity)
            record = load_sbom_document(engagement_id, report_id)
            if record is None:
                raise ValueError("SBOM evidence was not found in this engagement.")
            content = record.get("content")
            digest = record.get("sha256")
            document = record.get("document")
            if (
                record.get("engagement_id") != engagement_id
                or record.get("report_id") != report_id
                or not isinstance(content, bytes)
                or not _is_sha256(digest)
                or hashlib.sha256(content).hexdigest() != digest
                or record.get("size_bytes") != len(content)
                or not isinstance(document, dict)
            ):
                raise ValueError("SBOM evidence failed ownership or integrity validation.")
            document_format = str(document.get("format", "")).lower()
            components = record.get("components")
            if document_format not in {"cyclonedx", "spdx"}:
                raise ValueError("SBOM evidence uses an unsupported normalized format.")
            if not isinstance(components, list):
                raise ValueError("SBOM evidence has no normalized component inventory.")
            item = resolved.setdefault(
                "source.components",
                {"resolver": "engagement_sbom_artifact", "sources": []},
            )
            item["sources"].append({
                "source_type": "sbom_report_artifact",
                "source_id": str(report_id),
                "source_ref": f"report:{report_id}",
                "engagement_id": engagement_id,
                "artifact_sha256": digest,
                "artifact_size_bytes": len(content),
                "media_type": record.get("media_type"),
                "source_name": record.get("source_name"),
                "document_format": document_format,
                "component_count": len(components),
                "integrity_verified": True,
                "ownership_verified": True,
            })
            continue
        if source_type != "kubernetes_assessment_analysis":
            raise ValueError(f"Unsupported Core evidence source type: {source_type}")
        identity = (str(source_type), source_id)
        if identity in seen:
            continue
        seen.add(identity)

        record = load_kubernetes_analysis(engagement_id, source_id)
        if record is None:
            raise ValueError("Kubernetes analysis evidence was not found in this engagement.")
        analysis = record.get("analysis")
        if (
            record.get("engagement_id") != engagement_id
            or not isinstance(analysis, dict)
            or analysis.get("analysis_type") != "kubernetes_inventory_rbac_temporal"
            or analysis.get("findings_created") is not False
            or analysis.get("attack_graph_edges_created") is not False
        ):
            raise ValueError("Kubernetes analysis evidence has an unsupported record shape.")

        analysis_sha256 = record.get("analysis_sha256")
        source_digests = {
            "previous": record.get("previous_source_sha256"),
            "current": record.get("current_source_sha256"),
            "audit": record.get("audit_source_sha256"),
        }
        if not _is_sha256(analysis_sha256) or not all(
            _is_sha256(value) for value in source_digests.values()
        ):
            raise ValueError("Kubernetes analysis evidence has invalid digest provenance.")

        provenance: dict[str, object] = {
            "source_type": "kubernetes_assessment_analysis",
            "source_id": source_id,
            "engagement_id": engagement_id,
            "cluster_id": record.get("cluster_id"),
            "analysis_sha256": analysis_sha256,
            "analysis_integrity_verified": True,
            "source_digests": source_digests,
            "source_digest_status": "verified_at_ingestion_not_recomputed",
            "analyzer_version": record.get("analyzer_version"),
        }
        available: list[str] = []
        inventory = analysis.get("inventory")
        if (
            isinstance(inventory, dict)
            and isinstance(inventory.get("previous"), dict)
            and isinstance(inventory.get("current"), dict)
        ):
            available.append("kubernetes.inventory")
        if isinstance(analysis.get("rbac_analysis"), dict):
            available.append("kubernetes.rbac_bindings")
        if isinstance(analysis.get("audit_analysis"), dict):
            available.append("kubernetes.audit_events")
        if isinstance(analysis.get("workload_changes"), dict):
            available.append("kubernetes.workload_snapshots")

        for key in available:
            item = resolved.setdefault(
                key, {"resolver": "persisted_kubernetes_analysis", "sources": []}
            )
            item["sources"].append(dict(provenance))
    return resolved


def _is_sha256(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(character in "0123456789abcdef" for character in value)
    )