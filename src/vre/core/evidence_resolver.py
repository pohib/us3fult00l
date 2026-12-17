"""Resolve persisted evidence records into trusted Core prerequisite evidence."""

from __future__ import annotations

import hashlib
import ipaddress
import re
from collections.abc import Callable, Mapping, Sequence
from urllib.parse import urlsplit


def resolve_core_worker_report_evidence(
    engagement_id: str,
    task: object,
    report: object,
    *,
    target: str,
) -> dict[str, dict[str, object]]:
    """Resolve a persisted Nmap Worker report when its raw source is unavailable.

    This fallback trusts only a succeeded, current Task attempt and a normalized
    report whose Engagement, report ID, Task ID and attempt all match. It binds
    every discovered host/service identity to the original target. Because the
    raw scanner bytes are unavailable, it explicitly does not claim raw-source
    integrity; the normalized result is fingerprinted for provenance instead.
    """
    task_status = getattr(getattr(task, "status", None), "value", getattr(task, "status", None))
    task_id = getattr(task, "task_id", None)
    task_attempt = getattr(task, "attempt", None)
    task_engagement = getattr(task, "engagement_id", None)
    task_result = getattr(task, "result", None)
    if (
        task_status != "succeeded"
        or not isinstance(task_id, str)
        or not task_id
        or isinstance(task_attempt, bool)
        or not isinstance(task_attempt, int)
        or task_attempt < 1
        or task_engagement != engagement_id
        or getattr(task, "tool_id", None) != "nmap"
        or not isinstance(task_result, dict)
    ):
        raise ValueError("Worker report fallback requires the succeeded current Task attempt.")
    if getattr(task, "target", None) != target:
        raise ValueError("Worker report target does not match the original Task target.")
    report_data = (
        report.model_dump(mode="json")
        if hasattr(report, "model_dump")
        else report
    )
    if not isinstance(report_data, dict):
        raise ValueError("Normalized Worker report is unavailable.")
    report_id = report_data.get("report_id")
    if (
        isinstance(report_id, bool)
        or not isinstance(report_id, int)
        or task_result.get("report_id") != report_id
        or report_data.get("engagement_id") != engagement_id
        or report_data.get("origin_task_id") != task_id
        or report_data.get("origin_task_attempt") != task_attempt
    ):
        raise ValueError("Normalized Worker report does not match Task ownership or attempt.")
    parser = report_data.get("parser")
    if parser not in {
        "nmap", "nmap_text", "nmap_xml", "nmap_grepable", "masscan_json", "json"
    }:
        raise ValueError("Normalized Worker report uses an unsupported network scanner format.")
    parsed_result = task_result.get("parsed")
    if not isinstance(parsed_result, dict):
        raise ValueError("Completed Worker Task has no normalized scanner result.")
    hosts = report_data.get("hosts")
    services = report_data.get("services")
    if (
        not isinstance(hosts, list)
        or not isinstance(services, list)
        or not hosts and not services
    ):
        raise ValueError("Normalized Worker report has no host or service inventory.")

    parsed_hosts = parsed_result.get("hosts")
    parsed_services = parsed_result.get("services")
    if not isinstance(parsed_hosts, list) or not isinstance(parsed_services, list):
        raise ValueError("Completed Worker Task has incomplete normalized host/service data.")

    def host_identity(item: object) -> tuple[str, str]:
        if not isinstance(item, dict):
            raise ValueError("Worker report contains an invalid host identity.")
        return (
            str(item.get("address") or "").strip(),
            str(item.get("hostname") or "").strip().casefold(),
        )

    if {host_identity(item) for item in hosts} != {
        host_identity(item) for item in parsed_hosts
    }:
        raise ValueError("Normalized report hosts do not match the completed Task result.")

    def service_identity(item: object) -> tuple[str, str, str, str]:
        if not isinstance(item, dict):
            raise ValueError("Worker report contains an invalid service identity.")
        fingerprint = item.get("fingerprint")
        record = fingerprint if isinstance(fingerprint, dict) else item
        return (
            str(record.get("host") or "").strip(),
            str(record.get("port") or ""),
            str(record.get("protocol") or "").casefold(),
            str(record.get("service") or record.get("name") or "").casefold(),
        )

    if {service_identity(item) for item in services} != {
        service_identity(item) for item in parsed_services
    }:
        raise ValueError("Normalized report services do not match the completed Task result.")

    host_groups: list[set[str]] = []
    for host in hosts:
        if not isinstance(host, dict):
            raise ValueError("Normalized Worker report contains an invalid host record.")
        aliases = {
            value.strip()
            for value in (host.get("address"), host.get("hostname"))
            if isinstance(value, str) and value.strip()
        }
        if aliases:
            host_groups.append(aliases)
    for service in services:
        if not isinstance(service, dict):
            raise ValueError("Normalized Worker report contains an invalid service record.")
        fingerprint = service.get("fingerprint")
        record = fingerprint if isinstance(fingerprint, dict) else service
        host_value = record.get("host")
        if not isinstance(host_value, str) or not host_value.strip():
            raise ValueError("Every normalized service must identify its host.")
        normalized_host = host_value.strip()
        group = next(
            (item for item in host_groups if normalized_host in item),
            None,
        )
        if group is None:
            host_groups.append({normalized_host})
    if not host_groups:
        raise ValueError("Normalized Worker report has no target-bound host identity.")

    normalized_target = target.strip()
    if not normalized_target:
        raise ValueError("Worker report fallback requires the original Task target.")
    try:
        if "/" in normalized_target:
            network = ipaddress.ip_network(normalized_target, strict=False)
            matched = all(
                any(ipaddress.ip_address(alias) in network for alias in aliases)
                for aliases in host_groups
            )
        else:
            address = ipaddress.ip_address(normalized_target)
            matched = all(
                any(ipaddress.ip_address(alias) == address for alias in aliases)
                for aliases in host_groups
            )
    except ValueError:
        expected_hostname = normalized_target.rstrip(".").casefold()
        matched = all(
            expected_hostname in {
                alias.rstrip(".").casefold() for alias in aliases
            }
            for aliases in host_groups
        )
    if not matched:
        raise ValueError(
            "Normalized Worker report identities do not match the original Task target."
        )

    import json

    normalized_result = json.dumps(
        parsed_result, ensure_ascii=False, sort_keys=True,
        separators=(",", ":"), default=str,
    ).encode("utf-8")
    result_sha256 = hashlib.sha256(normalized_result).hexdigest()
    provenance = {
        "source_type": "network_worker_result",
        "source_id": str(report_id),
        "source_ref": f"task:{task_id}:attempt:{task_attempt}:report:{report_id}",
        "engagement_id": engagement_id,
        "task_id": task_id,
        "task_attempt": task_attempt,
        "target": normalized_target,
        "parser": parser,
        "normalized_result_sha256": result_sha256,
        "host_count": len(hosts),
        "service_count": len(services),
        "task_status_verified": True,
        "report_lineage_verified": True,
        "engagement_ownership_verified": True,
        "target_binding_verified": True,
        "raw_source_integrity_verified": False,
    }
    resolved: dict[str, dict[str, object]] = {}
    if hosts:
        resolved["network.hosts"] = {
            "resolver": "engagement_worker_report",
            "sources": [dict(provenance)],
        }
    if services:
        resolved["network.services"] = {
            "resolver": "engagement_worker_report",
            "sources": [dict(provenance)],
        }
    return resolved


def resolve_core_evidence_sources(
    engagement_id: str,
    sources: Sequence[Mapping[str, object]],
    *,
    load_kubernetes_analysis: Callable[[str, str], dict[str, object] | None],
    load_sbom_document: Callable[[str, int], dict[str, object] | None] | None = None,
    load_network_report: Callable[[str, int], dict[str, object] | None] | None = None,
    load_web_report: Callable[[str, int], dict[str, object] | None] | None = None,
    load_source_code_report: Callable[[str, int], dict[str, object] | None] | None = None,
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
        if source_type == "web_report_artifact":
            if load_web_report is None or not source_id.isdecimal():
                raise ValueError("Web evidence requires a valid engagement report ID.")
            report_id = int(source_id)
            identity = (str(source_type), str(report_id))
            if identity in seen:
                continue
            seen.add(identity)
            record = load_web_report(engagement_id, report_id)
            if record is None:
                raise ValueError("Web report evidence was not found in this engagement.")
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
                raise ValueError("Web report evidence failed ownership or integrity validation.")
            if report.get("parser") not in {"zap_xml", "burp_xml", "nuclei_json", "nuclei_text"}:
                raise ValueError("Web report evidence uses an unsupported scanner format.")
            base_url = source.get("base_url")
            expected_origin = _web_origin(base_url)
            findings = report.get("findings")
            if not isinstance(findings, list) or not findings:
                raise ValueError("Web report evidence has no normalized endpoint findings.")
            endpoints: list[dict[str, object]] = []
            api_endpoints: list[dict[str, object]] = []
            seen_endpoints: set[tuple[str, str]] = set()
            for finding in findings:
                if not isinstance(finding, dict):
                    raise ValueError("Web report contains an invalid normalized finding.")
                raw = finding.get("raw") if isinstance(finding.get("raw"), dict) else {}
                candidate = finding.get("matched_at") or raw.get("url")
                if not isinstance(candidate, str) or not candidate.strip():
                    raise ValueError("Every web finding must identify an absolute endpoint URL.")
                parsed = _web_url(candidate)
                if parsed is None:
                    raise ValueError("Every web finding must identify an absolute endpoint URL.")
                if parsed[0] != expected_origin:
                    raise ValueError(
                        "Web report contains an endpoint outside the selected base URL origin."
                    )
                _origin, normalized_url, path = parsed
                method = raw.get("method")
                method_value = (
                    str(method).upper()
                    if isinstance(method, str) and method.strip()
                    else None
                )
                identity_key = (method_value or "", normalized_url)
                if identity_key in seen_endpoints:
                    continue
                seen_endpoints.add(identity_key)
                endpoint = {
                    "url": normalized_url,
                    "path": path,
                    "method": method_value,
                    "finding_id": finding.get("finding_id"),
                    "title": finding.get("title"),
                    "severity": finding.get("severity"),
                    "source": finding.get("source"),
                }
                endpoints.append(endpoint)
                lowered_path = path.casefold()
                if (
                    lowered_path.startswith(("/api/", "/api", "/graphql", "/swagger", "/openapi"))
                    or "/v1/" in lowered_path
                    or "/v2/" in lowered_path
                ):
                    api_endpoints.append(endpoint)
            if not endpoints:
                raise ValueError("Web report evidence has no target-bound endpoints.")
            provenance = {
                "source_type": "web_report_artifact",
                "source_id": str(report_id),
                "source_ref": f"report:{report_id}",
                "engagement_id": engagement_id,
                "base_url": str(base_url),
                "artifact_sha256": digest,
                "artifact_size_bytes": len(content),
                "media_type": record.get("media_type"),
                "source_name": record.get("source_name"),
                "parser": report.get("parser"),
                "finding_count": len(findings),
                "endpoint_count": len(endpoints),
                "api_endpoint_count": len(api_endpoints),
                "integrity_verified": True,
                "ownership_verified": True,
                "base_url_binding_verified": True,
            }
            item = resolved.setdefault(
                "web.endpoints", {"resolver": "engagement_web_report", "sources": []}
            )
            item["sources"].append(dict(provenance, endpoints=endpoints))
            if api_endpoints:
                item = resolved.setdefault(
                    "web.api_surface", {"resolver": "engagement_web_report", "sources": []}
                )
                item["sources"].append(dict(provenance, endpoints=api_endpoints))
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
            if (
                not isinstance(components, list)
                or not components
                or not all(
                    isinstance(component, dict)
                    and isinstance(component.get("name"), str)
                    and bool(component["name"].strip())
                    and component.get("source_format") == document_format
                    for component in components
                )
            ):
                raise ValueError(
                    "SBOM evidence has no valid, non-empty normalized component inventory."
                )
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
                # Preserve the normalized inventory for downstream deterministic
                # dependency research; the raw SBOM remains separately immutable.
                "components": [dict(component) for component in components],
                "integrity_verified": True,
                "ownership_verified": True,
            })
            continue
        if source_type == "source_code_report_artifact":
            if load_source_code_report is None or not source_id.isdecimal():
                raise ValueError("Source-code evidence requires a valid engagement report ID.")
            report_id = int(source_id)
            identity = (str(source_type), str(report_id))
            if identity in seen:
                continue
            seen.add(identity)
            record = load_source_code_report(engagement_id, report_id)
            if record is None:
                raise ValueError("Source-code report evidence was not found in this engagement.")
            content = record.get("content")
            digest = record.get("sha256")
            report = record.get("report")
            expected_source_ref = f"report:{report_id}"
            source_ref = source.get("source_ref")
            if (
                record.get("engagement_id") != engagement_id
                or record.get("report_id") != report_id
                or not isinstance(content, bytes)
                or not _is_sha256(digest)
                or hashlib.sha256(content).hexdigest() != digest
                or record.get("size_bytes") != len(content)
                or not isinstance(report, dict)
                or report.get("parser") not in {"source_code", "sarif"}
                or report.get("source_sha256") != digest
                or source_ref != expected_source_ref
            ):
                raise ValueError(
                    "Source-code report evidence failed ownership, source binding, "
                    "or integrity validation."
                )
            try:
                content.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise ValueError("Source-code report artifact is not valid UTF-8.") from exc
            parser_name = str(report["parser"])
            findings = report.get("findings")
            if not isinstance(findings, list) or not findings:
                raise ValueError("Source-code report has no normalized security findings.")
            normalized_findings: list[dict[str, object]] = []
            all_cwe_ids: set[str] = set()
            tool_names: set[str] = set()
            for finding in findings:
                if (
                    not isinstance(finding, dict)
                    or not isinstance(finding.get("source"), str)
                    or not finding["source"].strip()
                    or not isinstance(finding.get("finding_id"), str)
                    or not finding["finding_id"].strip()
                    or not isinstance(finding.get("cwe_ids"), list)
                    or not isinstance(finding.get("raw"), dict)
                ):
                    raise ValueError("Source-code report contains an invalid normalized finding.")
                raw = finding["raw"]
                cwe_ids = finding["cwe_ids"]
                if not all(
                    isinstance(value, str) and re.fullmatch(r"CWE-[0-9]+", value)
                    for value in cwe_ids
                ):
                    raise ValueError("Source-code finding contains an invalid CWE identifier.")
                if parser_name == "source_code":
                    if (
                        finding["source"] != "aptt_source_analysis"
                        or not cwe_ids
                        or not isinstance(finding.get("matched_at"), str)
                    ):
                        raise ValueError(
                            "Internal source-analysis finding is missing its analyzer identity."
                        )
                    location = raw.get("location")
                    if (
                        not isinstance(location, dict)
                        or not isinstance(location.get("file"), str)
                        or not isinstance(location.get("line"), int)
                        or location["line"] < 1
                        or not isinstance(location.get("column"), int)
                        or location["column"] < 0
                    ):
                        raise ValueError(
                            "Source-code finding has invalid file/line provenance."
                        )
                    normalized_location = dict(location)
                else:
                    locations = raw.get("sarif_locations")
                    location = locations[0] if isinstance(locations, list) and locations else None
                    if (
                        not isinstance(location, dict)
                        or not isinstance(location.get("uri"), str)
                        or not location["uri"].strip()
                        or not isinstance(location.get("startLine"), int)
                        or location["startLine"] < 1
                    ):
                        raise ValueError(
                            "SARIF source finding has no valid physical file/line location."
                        )
                    start_column = location.get("startColumn", 1)
                    if not isinstance(start_column, int) or start_column < 1:
                        raise ValueError("SARIF source finding has an invalid start column.")
                    normalized_location = {
                        "file": location["uri"],
                        "line": location["startLine"],
                        "column": start_column - 1,
                        "column_base": "zero",
                    }
                    if isinstance(location.get("snippet"), str):
                        normalized_location["snippet"] = location["snippet"]
                    if not isinstance(finding.get("matched_at"), str):
                        raise ValueError("SARIF source finding is missing its artifact URI.")
                all_cwe_ids.update(cwe_ids)
                tool_names.add(finding["source"])
                normalized: dict[str, object] = {
                    "finding_id": finding["finding_id"],
                    "source": finding["source"],
                    "title": finding.get("title"),
                    "description": finding.get("description"),
                    "severity": finding.get("severity"),
                    "matched_at": finding.get("matched_at"),
                    "cwe_ids": list(cwe_ids),
                    "cve_ids": finding.get("cve_ids", []),
                    "tags": finding.get("tags", []),
                    "location": normalized_location,
                    "confidence": raw.get("confidence"),
                    "status": raw.get("status"),
                }
                if parser_name == "source_code":
                    for key in (
                        "validation_guidance",
                        "django_route_context",
                        "django_security_context",
                        "django_object_access_context",
                        "drf_object_access_chain",
                    ):
                        if key in raw:
                            normalized[key] = raw[key]
                else:
                    for key in ("sarif_rule", "sarif_code_flows", "sarif_related_locations"):
                        if key in raw:
                            normalized[key] = raw[key]
                normalized_findings.append(normalized)
            provenance = {
                "source_type": "source_code_report_artifact",
                "source_id": str(report_id),
                "source_ref": expected_source_ref,
                "engagement_id": engagement_id,
                "artifact_sha256": digest,
                "artifact_size_bytes": len(content),
                "media_type": record.get("media_type"),
                "source_name": record.get("source_name") or report.get("source_name"),
                "parser": parser_name,
                "analysis_kind": (
                    "deterministic_static_source_analysis"
                    if parser_name == "source_code"
                    else "sarif_static_analysis"
                ),
                "tools": sorted(tool_names),
                "finding_count": len(normalized_findings),
                "cwe_ids": sorted(all_cwe_ids),
                "findings": normalized_findings,
                "integrity_verified": True,
                "ownership_verified": True,
                "source_ref_binding_verified": True,
                "confirmation_status": "not_confirmed",
            }
            item = resolved.setdefault(
                "source.findings",
                {"resolver": "engagement_source_code_report", "sources": []},
            )
            item["sources"].append(provenance)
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


def _web_url(value: object) -> tuple[tuple[str, str, int], str, str] | None:
    """Parse an absolute HTTP(S) URL and return strict origin, URL and path."""
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = urlsplit(value.strip())
        if (
            parsed.scheme.lower() not in {"http", "https"}
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.fragment
        ):
            return None
        scheme = parsed.scheme.lower()
        hostname = parsed.hostname.rstrip(".").casefold()
        port = parsed.port or (443 if scheme == "https" else 80)
        origin = (scheme, hostname, port)
        host_display = f"[{hostname}]" if ":" in hostname else hostname
        default_port = (scheme == "https" and port == 443) or (scheme == "http" and port == 80)
        netloc = host_display if default_port else f"{host_display}:{port}"
        path = parsed.path or "/"
        query = f"?{parsed.query}" if parsed.query else ""
        normalized = f"{scheme}://{netloc}{path}{query}"
        return origin, normalized, path
    except ValueError:
        return None


def _web_origin(value: object) -> tuple[str, str, int]:
    """Validate the selected application base URL and return its exact origin."""
    parsed = _web_url(value)
    if parsed is None or urlsplit(str(value)).query:
        raise ValueError("Web report evidence requires a valid absolute HTTP(S) base_url.")
    return parsed[0]
