"""Deterministic, evidence-gap-driven follow-up reconnaissance planning."""

from __future__ import annotations

import hashlib
import ipaddress
import re
from collections.abc import Sequence
from urllib.parse import urlsplit

from vre.core.cwe_records import CweHypothesisRecord
from vre.core.findings import stable_finding_id
from vre.core.models import (
    ComponentResearch,
    Finding,
    FollowUpRecommendation,
    HostFingerprint,
    ServiceFingerprint,
    ServiceResearch,
    VulnerabilityCandidate,
)
from vre.cwe_intelligence import (
    infer_cwe_hypotheses,
    normalize_cwe_id,
    references_for_cwe_ids,
    references_for_hypotheses,
    validation_guidance_for_cwe_ids,
)
from vre.kb_references import references_for_recommendation
from vre.tools.planner import select_tools

_HOSTNAME_RE = re.compile(
    r"(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)"
    r"(?:\.(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?))*\.?$"
)


def _safe_host(value: str) -> str | None:
    """Accept IP addresses and DNS names only; never interpolate arbitrary scan text."""
    candidate = value.strip()
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        if _HOSTNAME_RE.fullmatch(candidate):
            return candidate.rstrip(".").lower()
    return None


def _finding_host_aliases(finding: Finding) -> set[str]:
    """Extract conservative host identities from normalized scanner evidence."""
    aliases: set[str] = set()
    if finding.host:
        host = _safe_host(finding.host)
        if host is not None:
            aliases.add(host)
    if finding.matched_at:
        try:
            parsed = urlsplit(finding.matched_at)
            valid_scheme = parsed.scheme.casefold() in {"http", "https"}
            hostname = parsed.hostname if valid_scheme else None
        except ValueError:
            hostname = None
        if hostname:
            host = _safe_host(hostname)
            if host is not None:
                aliases.add(host)
    return aliases


def _recommendation_has_literal_ip_target(target: str) -> bool:
    """Return whether a recommendation target is executable by current Nmap adapters."""
    endpoint = target.partition("/")[0]
    candidate = endpoint.rsplit(":", 1)[0] if "/" in target else endpoint
    try:
        ipaddress.ip_address(candidate)
    except ValueError:
        return False
    return True


def _recommendation_id(host: str, port: int | None, protocol: str, objective: str) -> str:
    material = f"{host}|{port or 0}|{protocol.lower()}|{objective}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:16]


def _host_research_context(
    service_research: Sequence[ServiceResearch],
    host_aliases: set[str],
    sources: Sequence[str],
    warnings: Sequence[str],
) -> tuple[str, list[str], str]:
    """Summarize service-level CVE research without converting leads into findings."""
    host_results = [
        item
        for item in service_research
        if item.fingerprint.state.casefold() == "open"
        and _safe_host(item.fingerprint.host) in host_aliases
    ]
    if not host_results:
        return "", [], ""

    candidates = {
        candidate.cve_id: candidate
        for item in host_results
        for candidate in item.candidates
    }
    unresolved_ids = sorted(
        cve_id
        for cve_id, candidate in candidates.items()
        if candidate.affected == "unknown"
    )
    incomplete_states = sorted(
        {
            item.lookup_status
            for item in host_results
            if item.lookup_status in {"partial", "failed", "deferred"}
        }
    )
    not_attempted = [
        item for item in host_results if item.lookup_status == "not_attempted"
    ]
    completed_without_candidates = [
        item
        for item in host_results
        if item.lookup_status == "completed" and not item.candidates
    ]
    context: list[str] = []
    missing: list[str] = []
    next_steps: list[str] = []

    if unresolved_ids:
        identifiers = ", ".join(unresolved_ids)
        context.append(
            f"Service-level research returned CVE candidates {identifiers}; "
            "host applicability remains unknown and these candidates are not "
            "confirmed vulnerabilities on this host."
        )
        missing.append(
            "host-level package/build applicability for candidate CVEs: "
            + identifiers
        )
        next_steps.append(
            "Compare the exact installed package revisions and vendor security "
            "advisories with these CVE candidates; verify distribution backports "
            "before assigning host applicability."
        )

    if not_attempted:
        context.append(
            "Vulnerability-intelligence lookup was not attempted for one or more "
            "open services because a usable CPE or product/version identity was "
            "unavailable; no-vulnerability conclusions are not available."
        )
        missing.append("exact service product, version, or supported CPE identity")
        next_steps.append(
            "Improve the service fingerprint with a version-detection result or "
            "a verified CPE before retrying vulnerability research."
        )

    if completed_without_candidates:
        context.append(
            "Vulnerability-intelligence lookup completed without returning CVE "
            "candidates for one or more services; this is not proof that those "
            "services are free of vulnerabilities."
        )
        missing.append(
            "vendor advisory and installed-package/software correlation for "
            "services with no returned CVE candidates"
        )
        next_steps.append(
            "Check the exact product release against vendor security advisories "
            "and installed package/software inventory; broaden research beyond NVD "
            "keyword/CPE results where appropriate."
        )

    if incomplete_states:
        states = ", ".join(incomplete_states)
        context.append(
            "Service-level vulnerability research is incomplete "
            f"(lookup states: {states}); this is not evidence that the services "
            "have no vulnerabilities."
        )
        missing.append("complete vulnerability-intelligence lookup for affected services")
        next_steps.append(
            "Review the report's source warnings and retry enrichment after the "
            "unavailable or deferred research sources can be reached."
        )
        if warnings:
            context.append(
                "One or more research-source warnings are recorded in this report."
            )

    if sources and (
        unresolved_ids or incomplete_states or not_attempted or completed_without_candidates
    ):
        context.append(
            "Research sources queried: " + ", ".join(dict.fromkeys(sources)) + "."
        )

    return " ".join(context), missing, " ".join(next_steps)


def _host_finding_context(
    findings: Sequence[Finding],
    vulnerabilities: Sequence[VulnerabilityCandidate],
    host_aliases: set[str],
    persisted_cwe_hypotheses: Sequence[CweHypothesisRecord] = (),
) -> tuple[str, list[str], str, list[str]]:
    """Correlate scanner findings and CWE intelligence to an identified host."""
    host_findings = [
        finding
        for finding in findings
        if _finding_host_aliases(finding) & host_aliases
    ]
    if not host_findings:
        return "", [], "", []

    host_finding_ids = {stable_finding_id(finding) for finding in host_findings}
    persisted_for_host = [
        item for item in persisted_cwe_hypotheses
        if item.finding_id in host_finding_ids
        and item.status not in {"rejected", "superseded"}
    ]
    cve_ids = sorted({cve for finding in host_findings for cve in finding.cve_ids})
    cwe_ids = sorted(
        {cwe for finding in host_findings for cwe in finding.cwe_ids}
        | {item.cwe_id for item in persisted_for_host}
    )
    explicit_cwe_ids = {
        normalized
        for value in cwe_ids
        if (normalized := normalize_cwe_id(value)) is not None
    }
    cwe_hypotheses = [
        item for item in infer_cwe_hypotheses(host_findings)
        if item.cwe_id not in explicit_cwe_ids
    ]
    cwe_references = list(dict.fromkeys(
        references_for_cwe_ids(cwe_ids)
        + references_for_hypotheses(cwe_hypotheses)
    ))
    persisted_guidance = [
        guidance
        for item in persisted_for_host
        for guidance in item.validation_guidance
    ]
    cwe_guidance = list(dict.fromkeys(
        validation_guidance_for_cwe_ids(cwe_ids)
        + [item.validation_guidance for item in cwe_hypotheses]
        + persisted_guidance
    ))
    persisted_component_context = sorted({
        " ".join(
            part for part in (
                component.name,
                f"version {component.version}" if component.version else "",
                f"({component.ecosystem})" if component.ecosystem else "",
            ) if part
        )
        for item in persisted_for_host
        for component in item.component_context
        if component.name or component.version or component.ecosystem
    })
    persisted_summary = ""
    if persisted_for_host:
        statuses = sorted({
            f"{item.cwe_id}: status={item.status}, confidence={item.confidence}, "
            f"source={item.mapping_source}"
            for item in persisted_for_host
        })
        persisted_summary = (
            " Persistent CWE hypothesis record(s): "
            + "; ".join(statuses)
            + ". These records are engagement-scoped analysis state; status and "
            "confidence are preserved and are not upgraded by Planner."
        )
        if persisted_component_context:
            persisted_summary += (
                " Recorded component context: "
                + "; ".join(persisted_component_context[:8])
                + "."
            )
    persisted_missing = [
        gap for item in persisted_for_host for gap in item.missing_evidence
    ]
    descriptions = sorted({finding.title for finding in host_findings if finding.title})
    finding_sources = sorted({finding.source for finding in host_findings if finding.source})
    finding_ids = sorted({
        finding.finding_id for finding in host_findings if finding.finding_id
    })
    source_context = (
        f" Scanner source(s): {', '.join(finding_sources)}."
        if finding_sources else ""
    )
    record_context = (
        f" Source record ID(s): {', '.join(finding_ids[:5])}."
        if finding_ids else ""
    )
    finding_locations = sorted({
        finding.matched_at for finding in host_findings if finding.matched_at
    })
    location_context = (
        f" Affected location(s): {', '.join(finding_locations[:3])}."
        if finding_locations else ""
    )
    finding_ports = sorted({
        finding.port for finding in host_findings if finding.port is not None
    })
    port_context = (
        f" Affected port(s): {', '.join(str(port) for port in finding_ports)}."
        if finding_ports else ""
    )
    if not cve_ids:
        title_context = (
            f" Scanner finding title(s): {', '.join(descriptions[:3])}."
            if descriptions else ""
        ) + source_context + record_context + location_context + port_context
        if cwe_ids or cwe_hypotheses:
            identifiers = ", ".join(cwe_ids)
            context = (
                "CWE weakness classification(s) or persisted hypothesis record(s) "
                f"associated with this host: {identifiers}."
                if identifiers else ""
            )
            if cwe_hypotheses:
                context += (
                    " Deterministic wording-based CWE hypothesis/hypotheses: "
                    + "; ".join(
                        f"{item.cwe_id} ({item.label})"
                        for item in cwe_hypotheses
                    )
                    + ". These are candidate mappings inferred from scanner text, "
                    "not explicit scanner classifications or confirmed weaknesses; "
                    "their inferred confidence is low."
                )
                provenance = [
                    f"{item.cwe_id}: {reference}"
                    for item in cwe_hypotheses
                    for reference in item.evidence_provenance
                ]
                if provenance:
                    context += " CWE evidence provenance: " + " | ".join(provenance[:12]) + "."
            context += persisted_summary
            context += (
                title_context
                + " A CWE classification does not establish that the affected "
                "component is vulnerable or exploitable."
            )
            missing = [
                "the exact affected component, version, and configuration",
                "the affected endpoint or code path and its security-relevant "
                "request/response evidence",
                "reproduction preconditions and a focused validation result",
                *(gap for item in cwe_hypotheses for gap in item.missing_evidence),
                *persisted_missing,
            ]
            next_action = (
                "Review the original scanner evidence and linked CWE guidance, verify "
                "the root cause and affected execution path, then perform focused "
                "non-destructive validation before treating the weakness as confirmed."
            )
            if cwe_guidance:
                next_action += " " + " ".join(cwe_guidance)
            return context, list(dict.fromkeys(missing)), next_action, cwe_references
        context = (
            "Imported scanner finding(s) are correlated to this host, but no CVE or "
            "CWE identifier is available."
            + title_context
            + " Treat the scanner output as an unverified lead until its underlying "
            "evidence and affected component are reviewed."
        )
        missing = [
            "the exact affected asset, endpoint, or component",
            "the original scanner request/response or equivalent supporting evidence",
            "reproduction preconditions and a focused validation result",
        ]
        next_action = (
            "Inspect the original scanner record and raw evidence, determine what "
            "component and behavior it refers to, then perform a focused validation."
        )
        return context, missing, next_action, []

    enriched = {item.cve_id: item for item in vulnerabilities if item.cve_id in cve_ids}
    unresolved = sorted(
        cve_id for cve_id in cve_ids
        if cve_id not in enriched or enriched[cve_id].affected == "unknown"
    )
    confirmed_not_affected = sorted(
        cve_id for cve_id in cve_ids
        if cve_id in enriched and enriched[cve_id].affected == "not_affected"
    )
    context = (
        "Imported scanner evidence reports CVE candidate(s) "
        + ", ".join(cve_ids)
        + (f" in finding(s): {', '.join(descriptions[:3])}." if descriptions else ".")
        + source_context
        + record_context
        + location_context
        + port_context
        + " Scanner detections and CVE identifiers are leads, not proof of host-level "
        "exploitability; verify the exact installed product/package build and vendor "
        "advisory before confirming applicability."
    )
    if cwe_ids:
        context += (
            " Associated CWE weakness classification(s) or hypothesis record(s): "
            + ", ".join(cwe_ids)
            + ". CWE describes a weakness class independently of CVE applicability "
            "and does not by itself confirm that the weakness is present or exploitable."
        )
    if cwe_hypotheses:
        context += (
            " Scanner wording also suggests unconfirmed CWE candidate(s): "
            + ", ".join(f"{item.cwe_id} ({item.label})" for item in cwe_hypotheses)
            + ". These candidates require root-cause evidence and are not "
            "explicit scanner mappings."
        )
    if persisted_for_host:
        context += persisted_summary
    if confirmed_not_affected:
        context += (
            " Enrichment currently marks these candidate(s) not affected: "
            + ", ".join(confirmed_not_affected)
            + "; retain the source evidence and review the applicability basis."
        )
    missing = (
        ["exact installed product/package name and version",
         "vendor advisory and patch/backport applicability for: " + ", ".join(unresolved)]
        if unresolved else
        [
            "installed product/package build and evidence supporting the enriched "
            "applicability result"
        ]
    )
    missing.extend(persisted_missing)
    next_action = (
        "Correlate the scanner finding with authenticated package/software inventory and "
        "vendor security advisories; keep the CVE as unconfirmed until build-level "
        "applicability is established."
    )
    if cwe_guidance:
        next_action += " " + " ".join(cwe_guidance)
    return context, missing, next_action, cwe_references


def generate_follow_up_recommendations(
    services: Sequence[ServiceFingerprint],
    hosts: Sequence[HostFingerprint] = (),
    service_research: Sequence[ServiceResearch] = (),
    service_research_warnings: Sequence[str] = (),
    service_research_sources: Sequence[str] = (),
    findings: Sequence[Finding] = (),
    vulnerabilities: Sequence[VulnerabilityCandidate] = (),
    persisted_cwe_hypotheses: Sequence[CweHypothesisRecord] = (),
    component_research: Sequence[ComponentResearch] = (),
) -> list[FollowUpRecommendation]:
    """Build deterministic, narrowly scoped commands from observed evidence gaps.

    This function never executes commands. Recommendations are emitted only for
    confirmed-open services and valid IP/DNS targets.
    """
    recommendations: list[FollowUpRecommendation] = []
    finding_kb_refs_by_target: dict[str, list[str]] = {}
    seen: set[str] = set()

    for service in services:
        if service.state.casefold() != "open":
            continue
        target = _safe_host(service.host)
        if target is None:
            continue

        missing: list[str] = []
        if not service.product:
            missing.append("product identity")
        if not service.version:
            missing.append("exact service version")

        protocol = service.protocol.casefold()
        if protocol not in {"tcp", "udp"}:
            continue
        objective = "Identify the service product and exact version"
        if missing:
            recommendation_id = _recommendation_id(
                target, service.port, protocol, objective
            )
            if recommendation_id not in seen:
                seen.add(recommendation_id)
                port_prefix = "T" if protocol == "tcp" else "U"
                scan_flags = (
                    "-sV --version-light"
                    if protocol == "tcp"
                    else "-sU -sV --version-light"
                )
                command = f"nmap {scan_flags} -p {port_prefix}:{service.port} {target}"
                recommendations.append(
                    FollowUpRecommendation(
                        recommendation_id=recommendation_id,
                        reason=(
                            "The port is confirmed open, but the fingerprint does not contain "
                            + " and ".join(missing)
                            + "."
                        ),
                        target=f"{target}:{service.port}/{protocol}",
                        missing_data=missing,
                        objective=objective,
                        tool="nmap",
                        command=command,
                        execution_profile=(
                            "service_detection" if protocol == "tcp" else None
                        ),
                        expected_evidence=(
                            "Service probe response, product name, version string, and any "
                            "additional service fingerprint reported by Nmap."
                        ),
                        priority="high" if not service.product else "medium",
                        status="suggested",
                        next_action=(
                            "Submit the command output to APTT; it will update the fingerprint "
                            "and repeat vulnerability correlation."
                        ),
                    )
                )

        service_name = (service.service or "").casefold()
        script_group: tuple[str, str, str] | None = None
        if (
            service_name in {"http", "https", "ssl/http", "http-proxy"}
            or service.port in {80, 443, 8000, 8080, 8443, 8888, 9443}
        ):
            is_tls = (
                service_name in {"https", "ssl/http"}
                or service.port in {443, 8443, 9443}
            )
            scripts = "http-title,http-headers,ssl-cert" if is_tls else "http-title,http-headers"
            script_group = (
                scripts,
                "Collect HTTP response metadata and TLS certificate details",
                "HTTP title, response headers, and (for TLS) certificate metadata.",
            )
        elif service_name.startswith("ssh") or service.port in {22, 2222}:
            script_group = (
                "ssh2-enum-algos,ssh-hostkey",
                "Collect SSH algorithm and host-key metadata",
                "Supported SSH algorithms and public host-key fingerprints.",
            )
        elif (
            service_name.startswith("smb")
            or service_name == "netbios-ssn"
            or service.port in {139, 445}
        ):
            script_group = (
                "smb-protocols,smb-security-mode,smb2-security-mode",
                "Identify SMB protocol and security configuration",
                "Negotiated SMB dialects and security-mode metadata.",
            )
        elif service_name in {"ms-wbt-server", "rdp"} or service.port == 3389:
            script_group = (
                "rdp-enum-encryption",
                "Identify RDP security and encryption configuration",
                "RDP security protocols and encryption-level metadata.",
            )
        elif service_name in {"ldap", "ldaps"} or service.port in {389, 636}:
            script_group = (
                "ldap-rootdse",
                "Collect LDAP RootDSE capability metadata",
                "RootDSE naming contexts and supported LDAP capabilities.",
            )

        elif service_name in {"domain", "dns"} or service.port == 53:
            if protocol == "udp":
                script_group = (
                    "dns-nsid",
                    "Collect DNS server identity metadata",
                    "DNS NSID response metadata when the server supports it.",
                )
        elif service_name in {"snmp", "snmptrap"} or service.port == 161:
            if protocol == "udp":
                script_group = (
                    "snmp-info",
                    "Collect SNMP system and interface metadata",
                    "SNMP system description and exposed management metadata.",
                )
        elif service_name in {"mysql", "mysqlx"} or service.port in {3306, 33060}:
            script_group = (
                "mysql-info",
                "Identify MySQL server version and handshake metadata",
                "MySQL protocol version and server handshake information.",
            )
        elif service_name in {"ms-sql-s", "ms-sql"} or service.port == 1433:
            script_group = (
                "ms-sql-info",
                "Identify Microsoft SQL Server instance metadata",
                "SQL Server product/version and instance discovery metadata.",
            )
        elif service_name in {"mongodb"} or service.port in {27017, 27018, 27019}:
            script_group = (
                "mongodb-info",
                "Identify MongoDB server metadata",
                "MongoDB version and server build information when disclosed.",
            )
        elif service_name in {"oracle-tns"} or service.port == 1521:
            script_group = (
                "oracle-tns-version",
                "Identify Oracle TNS listener version metadata",
                "Oracle TNS listener version response when disclosed.",
            )
        elif service_name in {"memcached"} or service.port == 11211:
            script_group = (
                "memcached-info",
                "Collect Memcached server metadata",
                "Memcached version, uptime, and server settings exposed by the info command.",
            )

        if script_group is not None and (protocol == "tcp" or service.port in {53, 161}):
            scripts, script_objective, expected = script_group
            script_id = _recommendation_id(
                target, service.port, protocol, script_objective
            )
            if script_id not in seen:
                seen.add(script_id)
                recommendations.append(
                    FollowUpRecommendation(
                        recommendation_id=script_id,
                        reason=(
                            f"The open {service_name or str(service.port)} endpoint can "
                            "provide protocol-specific configuration evidence that is "
                            "not represented in the current fingerprint."
                        ),
                        target=f"{target}:{service.port}/{protocol}",
                        missing_data=["protocol-specific configuration evidence"],
                        objective=script_objective,
                        tool="nmap",
                        command=(
                            f"nmap {'-sV' if protocol == 'tcp' else '-sU -sV'} "
                            f"--script {scripts} -p "
                            f"{'T' if protocol == 'tcp' else 'U'}:{service.port} {target}"
                        ),
                        expected_evidence=expected,
                        priority="medium",
                        status="suggested",
                        next_action=(
                            "Review the returned metadata and submit the scan output to APTT "
                            "for correlation with the existing service evidence."
                        ),
                    )
                )

    # A host with no open ports needs a coverage decision, not a false conclusion
    # that the host exposes no services.
    for host in hosts:
        if host.status.casefold() not in {"up", "alive"}:
            continue
        target = _safe_host(host.address)
        if target is None:
            continue
        host_aliases = {target}
        if host.hostname:
            normalized_hostname = _safe_host(host.hostname)
            if normalized_hostname is not None:
                host_aliases.add(normalized_hostname)
        host_services = [
            item for item in services if _safe_host(item.host) in host_aliases
        ]
        research_context, research_missing, research_next = _host_research_context(
            service_research,
            host_aliases,
            service_research_sources,
            service_research_warnings,
        )
        finding_context, finding_missing, finding_next, finding_kb_refs = _host_finding_context(
            findings, vulnerabilities, host_aliases, persisted_cwe_hypotheses
        )
        finding_kb_refs_by_target[target] = finding_kb_refs
        research_context = " ".join(
            part for part in (research_context, finding_context) if part
        )
        research_missing.extend(finding_missing)
        research_next = " ".join(
            part for part in (research_next, finding_next) if part
        )

        # OS identification is a separate evidence gap from port/service discovery.
        # Keep it as operator guidance until a dedicated bounded profile exists.
        if not host.os_matches:
            os_objective = "Identify the operating system and platform family"
            os_id = _recommendation_id(target, None, "host", os_objective)
            if os_id not in seen:
                seen.add(os_id)
                recommendations.append(
                    FollowUpRecommendation(
                        recommendation_id=os_id,
                        reason=(
                            "The host is reported up, but the evidence contains no OS "
                            "fingerprint. Service banners alone are insufficient to "
                            "establish the host platform or select platform-specific checks. "
                            + research_context
                        ).strip(),
                        target=target,
                        missing_data=[
                            "operating system family",
                            "OS version/build where fingerprinting permits",
                            "fingerprint confidence and match evidence",
                            *research_missing,
                        ],
                        objective=os_objective,
                        tool="nmap",
                        command=(
                            "nmap -O --osscan-limit -Pn --max-retries 2 "
                            "--host-timeout 2m " + target
                        ),
                        expected_evidence=(
                            "Nmap OS match candidates, accuracy/confidence, device type, "
                            "and fingerprint limitations."
                        ),
                        priority="medium",
                        status="suggested",
                        next_action=(
                            "Review whether the host permits OS fingerprint probes, run "
                            "within the engagement's active-scan policy, and import the "
                            "result to refine platform-specific follow-up planning. "
                            + research_next
                        ).strip(),
                    )
                )

        os_description = " ".join(host.os_matches).casefold()
        if "linux" in os_description:
            package_objective = "Collect Linux distribution and package inventory"
            package_id = _recommendation_id(
                target, None, "host", package_objective
            )
            if package_id not in seen:
                seen.add(package_id)
                package_command = (
                    "cat /etc/os-release && "
                    "(command -v dpkg-query >/dev/null 2>&1 && "
                    "dpkg-query -W -f='${binary:Package}\\t${Version}\\n' || "
                    "command -v rpm >/dev/null 2>&1 && "
                    "rpm -qa --qf '%{NAME}\\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}\\n')"
                )
                recommendations.append(
                    FollowUpRecommendation(
                        recommendation_id=package_id,
                        reason=(
                            "The host has a Linux OS fingerprint, but no distribution "
                            "release or installed package revision inventory is attached. "
                            "Network service banners cannot establish distro backports "
                            "or the exact package build. "
                            + research_context
                        ).strip(),
                        target=target,
                        missing_data=[
                            "distribution and release",
                            "installed package name",
                            "full package revision",
                            "backport/security patch status",
                            "vendor advisory references",
                            *research_missing,
                        ],
                        objective=package_objective,
                        tool="host-shell",
                        command=package_command,
                        expected_evidence=(
                            "Linux distribution release and installed package versions "
                            "including Debian revisions or RPM release fields."
                        ),
                        priority="high",
                        status="suggested",
                        next_action=(
                            "Run read-only inventory commands on the assessment host, "
                            "import the output into APTT, and correlate package revisions "
                            "with distribution vendor advisories and backported fixes. "
                            + research_next
                        ).strip(),
                    )
                )

        if any(term in os_description for term in ("windows", "microsoft")):
            windows_objective = "Collect Windows OS, installed-software, and hotfix inventory"
            windows_id = _recommendation_id(
                target, None, "host", windows_objective
            )
            if windows_id not in seen:
                seen.add(windows_id)
                recommendations.append(
                    FollowUpRecommendation(
                        recommendation_id=windows_id,
                        reason=(
                            "The host fingerprint indicates Microsoft Windows, but the "
                            "evidence has no OS build, installed-software, or hotfix inventory. "
                            "These details are needed to distinguish product versions and "
                            "assess patch applicability. "
                            + research_context
                        ).strip(),
                        target=target,
                        missing_data=[
                            "Windows edition and build",
                            "installed application names and versions",
                            "installed hotfix identifiers and dates",
                            "publisher metadata",
                            *research_missing,
                        ],
                        objective=windows_objective,
                        tool="windows-shell",
                        command=(
                            "Get-CimInstance Win32_OperatingSystem | "
                            "Select-Object Caption,Version,BuildNumber,OSArchitecture; "
                            "Get-ItemProperty "
                            "'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',"
                            "'HKLM:\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\"
                            "Uninstall\\*' "
                            "-ErrorAction SilentlyContinue | "
                            "Where-Object { $_.DisplayName } | "
                            "Select-Object DisplayName,DisplayVersion,Publisher; "
                            "Get-HotFix | Select-Object -First 100 "
                            "HotFixID,InstalledOn,Description"
                        ),
                        expected_evidence=(
                            "Windows edition/build/architecture, installed application "
                            "versions and publishers, and recent hotfix identifiers."
                        ),
                        priority="high",
                        status="suggested",
                        next_action=(
                            "Run in an elevated or otherwise appropriately privileged "
                            "PowerShell session on the assessed host, import the output, "
                            "and correlate exact builds and hotfixes with vendor advisories. "
                            + research_next
                        ).strip(),
                    )
                )

        open_tcp_ports = sorted(
            {
                item.port
                for item in host_services
                if item.protocol.casefold() == "tcp"
                and item.state.casefold() == "open"
            }
        )
        if (
            any(term in os_description for term in ("windows", "microsoft"))
            and 445 in open_tcp_ports
            and 389 in open_tcp_ports
        ):
            ad_objective = "Identify Active Directory domain-controller indicators"
            ad_id = _recommendation_id(target, None, "host", ad_objective)
            if ad_id not in seen:
                seen.add(ad_id)
                recommendations.append(
                    FollowUpRecommendation(
                        recommendation_id=ad_id,
                        reason=(
                            "Both SMB and LDAP are confirmed open on the same host. "
                            "This combination can indicate an Active Directory domain "
                            "controller, but the current evidence does not establish "
                            "the domain name, naming contexts, or server role."
                        ),
                        target=target,
                        missing_data=[
                            "LDAP naming contexts",
                            "DNS/NetBIOS domain name",
                            "SMB-reported domain and computer role",
                            "domain-controller indicators",
                        ],
                        objective=ad_objective,
                        tool="nmap",
                        command=(
                            "nmap -sV -Pn --script smb-os-discovery,ldap-rootdse "
                            "-p T:389,445 " + target
                        ),
                        expected_evidence=(
                            "SMB workgroup/domain and computer-role metadata plus "
                            "LDAP RootDSE naming contexts and supported capabilities."
                        ),
                        priority="high",
                        status="suggested",
                        next_action=(
                            "Review the metadata as an AD hypothesis, import the scan "
                            "output, and plan domain-specific checks only after the "
                            "domain and reachable services are established."
                        ),
                    )
                )


        # TCP and UDP coverage are independent; absent transports remain unknown.
        observed_protocols = {
            item.protocol.casefold()
            for item in host_services
            if item.protocol.casefold() in {"tcp", "udp"}
        }
        for protocol, top_ports in (("tcp", 1000), ("udp", 20)):
            if protocol in observed_protocols:
                continue
            if not host_services and protocol == "tcp":
                # Preserve the established no-fingerprint TCP command profile below.
                continue
            objective = (
                "Establish common TCP service coverage"
                if protocol == "tcp"
                else "Establish common UDP service coverage"
            )
            recommendation_id = _recommendation_id(
                target, None, protocol, objective
            )
            if recommendation_id in seen:
                continue
            seen.add(recommendation_id)
            scan_flag = "-sT" if protocol == "tcp" else "-sU"
            recommendations.append(
                FollowUpRecommendation(
                    recommendation_id=recommendation_id,
                    reason=(
                        f"The imported evidence contains no {protocol.upper()} port "
                        "coverage for this host. This protocol remains unassessed; "
                        "the other transport does not establish its state."
                    ),
                    target=target,
                    missing_data=[f"{protocol.upper()} port coverage"],
                    objective=objective,
                    tool="nmap",
                    command=(
                        f"nmap {scan_flag} -Pn --reason --top-ports "
                        f"{top_ports} {target}"
                    ),
                    expected_evidence=(
                        f"{protocol.upper()} port states with Nmap reason codes and "
                        "service fingerprints for any newly open ports."
                    ),
                    priority="medium",
                    status="suggested",
                    next_action=(
                        "Review protocol coverage and scan vantage before running "
                        "this operator-selected check; import the result to update "
                        "only the protocol that was tested."
                    ),
                )
            )

        if any(item.state.casefold() == "open" for item in host_services):
            continue

        objective = "Establish common TCP service coverage"
        if not host_services:
            recommendation_id = _recommendation_id(target, None, "tcp", objective)
            if recommendation_id not in seen:
                seen.add(recommendation_id)
                recommendations.append(
                    FollowUpRecommendation(
                        recommendation_id=recommendation_id,
                        reason=(
                            "The host is reported up, but the imported scan contains no "
                            "service fingerprints. This is a coverage gap, not proof that "
                            "no ports are open."
                        ),
                        target=target,
                        missing_data=["TCP port coverage", "open service fingerprints"],
                        objective=objective,
                        tool="nmap",
                        command="nmap -sT --top-ports 1000 " + target,
                        expected_evidence=(
                            "TCP port states for the 1,000 most common ports and service "
                            "fingerprints for ports reported open."
                        ),
                        priority="medium",
                        status="suggested",
                        next_action=(
                            "Import the scan output into APTT. If all ports are filtered or "
                            "closed, review scan scope, routing, and firewall behavior."
                        ),
                    )
                )
            continue

        by_protocol: dict[str, list[ServiceFingerprint]] = {}
        for item in host_services:
            protocol = item.protocol.casefold()
            if protocol in {"tcp", "udp"}:
                by_protocol.setdefault(protocol, []).append(item)

        for protocol, protocol_services in by_protocol.items():
            filtered_ports = sorted(
                {
                    item.port
                    for item in protocol_services
                    if item.state.casefold() in {"filtered", "open|filtered", "closed|filtered"}
                }
            )
            if filtered_ports:
                scan_flag = "-sT" if protocol == "tcp" else "-sU"
                port_prefix = "T" if protocol == "tcp" else "U"
                port_list = ",".join(str(port) for port in filtered_ports)
                command = (
                    f"nmap {scan_flag} -Pn --reason -p {port_prefix}:{port_list} {target}"
                )
                missing = [f"{protocol.upper()} reachability for filtered ports"]
                reason = (
                    "No service was reported open on this host. The imported scan marked "
                    f"{protocol.upper()} ports as filtered; a targeted follow-up can help "
                    "distinguish filtering behavior from scan-method limitations."
                )
            else:
                scan_flag = "-sT" if protocol == "tcp" else "-sU"
                top_ports = 1000 if protocol == "tcp" else 100
                command = (
                    f"nmap {scan_flag} -Pn --reason --top-ports {top_ports} {target}"
                )
                missing = [f"{protocol.upper()} coverage beyond the imported port set"]
                reason = (
                    "The imported scan reported no open ports for this protocol. Its "
                    "coverage may be narrower than the common-port set; this recommendation "
                    "checks a bounded additional range."
                )

            no_ports_objective = f"Investigate no-open-ports result ({protocol.upper()})"
            recommendation_id = _recommendation_id(
                target, None, protocol, no_ports_objective
            )
            if recommendation_id in seen:
                continue
            seen.add(recommendation_id)
            recommendations.append(
                FollowUpRecommendation(
                    recommendation_id=recommendation_id,
                    reason=reason,
                    target=target,
                    missing_data=missing,
                    objective=no_ports_objective,
                    tool="nmap",
                    command=command,
                    expected_evidence=(
                        "Port states with Nmap reason codes; any newly open ports can be "
                        "submitted for service detection and vulnerability correlation."
                    ),
                    priority="high" if filtered_ports else "medium",
                    status="suggested",
                    next_action=(
                        "Import the output into APTT. Interpret filtered results alongside "
                        "routing, firewall policy, scan privileges, and selected scan method."
                    ),
                )
            )

    # Component evidence is planned independently from host/service fingerprints:
    # an SBOM component must not be assigned to a host without explicit correlation.
    for item in component_research:
        component = item.component
        component_name = component.name.strip() or "unnamed component"
        component_version = component.version.strip() if component.version else ""
        purl = component.purl.strip() if component.purl else ""
        ecosystem = component.ecosystem or component.source_format
        package_identity = (
            purl
            or f"{ecosystem}:"
            f"{component.group + '/' if component.group else ''}{component_name}"
        )
        target = (
            f"component:{ecosystem}/{component_name[:140]}"
            + (f"@{component_version[:96]}" if component_version else "")
        )
        objective = (
            "Attribute the component to the assessed deployment and validate "
            "vulnerability applicability"
        )
        recommendation_id = _recommendation_id(
            package_identity, None, "component", objective
        )
        if recommendation_id in seen:
            continue

        missing: list[str] = []
        context: list[str] = []
        advisory_ids = sorted({
            advisory.advisory_id for advisory in item.advisories
            if advisory.advisory_id
        })
        cve_ids = sorted({
            candidate.cve_id for candidate in item.candidates
        })
        unresolved_cves = sorted({
            candidate.cve_id for candidate in item.candidates
            if candidate.affected == "unknown"
        })
        not_affected_cves = sorted({
            candidate.cve_id for candidate in item.candidates
            if candidate.affected == "not_affected"
        })

        if not component_version:
            missing.append("exact installed component version")
            context.append("The SBOM component has no exact version.")
        if not component.purl and not component.cpe:
            missing.append("canonical package identity (PURL or CPE)")
            context.append(
                "The component has no PURL or CPE, limiting reliable advisory correlation."
            )
        if item.lookup_status != "completed":
            missing.append(
                f"completed NVD/CPE component lookup (status: {item.lookup_status})"
            )
            context.append(
                f"NVD/CPE component research status is {item.lookup_status}; "
                "a missing result is not a negative applicability decision."
            )
        if item.osv_lookup_status != "completed":
            missing.append(
                f"completed OSV package lookup (status: {item.osv_lookup_status})"
            )
            context.append(
                f"OSV package research status is {item.osv_lookup_status}; "
                "unsupported package types, missing versions, and source failures "
                "must remain visible as evidence gaps."
            )
        if advisory_ids:
            aliases = sorted({
                alias for advisory in item.advisories for alias in advisory.aliases
            })
            context.append(
                "OSV returned advisory record(s) for the queried package identity/version: "
                + ", ".join(advisory_ids)
                + (
                    " (aliases: " + ", ".join(aliases[:12]) + ")"
                    if aliases else ""
                )
                + ". This is a package-level advisory match, not proof that the "
                "component is deployed on a particular runtime asset or exploitable."
            )
            missing.extend([
                "runtime/deployment asset associated with this SBOM component",
                "exact vendor build/revision and distribution-specific affected-version evidence",
                "vendor advisory evidence needed to determine applicability to the installed build",
            ])
        elif item.osv_lookup_status == "completed":
            context.append(
                "OSV lookup completed without returning an advisory for this package "
                "identity/version; this does not establish that the component is free "
                "of vulnerabilities or vendor-specific advisories."
            )
            missing.extend([
                "vendor security advisory coverage for this exact component build",
                "runtime/deployment asset associated with this SBOM component",
            ])
        if unresolved_cves:
            context.append(
                "NVD CPE research produced CVE candidate(s) with unknown applicability: "
                + ", ".join(unresolved_cves)
                + ". A CPE match is a research lead, not confirmation."
            )
            missing.extend([
                "vendor build and patch/backport applicability for CVE candidates: "
                + ", ".join(unresolved_cves)
            ])
        if not_affected_cves:
            context.append(
                "Research currently labels these CVE candidate(s) not affected: "
                + ", ".join(not_affected_cves)
                + "; preserve and review the underlying applicability evidence."
            )
        if cve_ids and not unresolved_cves and not not_affected_cves:
            context.append(
                "CVE candidate records are present; review their individual applicability "
                "evidence before treating any as relevant to this component."
            )
        if not missing:
            # Even completed lookups do not establish deployment or vendor-build truth.
            missing.extend([
                "runtime/deployment asset associated with this SBOM component",
                "vendor build/revision and backport evidence",
            ])
        missing = list(dict.fromkeys(missing))
        if not context:
            context.append(
                "Component inventory was imported, but no correlated advisory result "
                "establishes runtime deployment or vendor patch applicability."
            )
        seen.add(recommendation_id)
        recommendations.append(
            FollowUpRecommendation(
                recommendation_id=recommendation_id,
                reason=" ".join(context),
                target=target,
                missing_data=missing,
                objective=objective,
                tool="component-review",
                command=(
                    "No command generated: obtain deployment-attribution evidence and the exact "
                    "installed build/revision, plus authoritative affected-version "
                    "evidence from the runtime inventory or vendor source."
                ),
                expected_evidence=(
                    "Validated package identity/version and SBOM provenance; evidence-backed "
                    "runtime asset mapping; exact vendor build/revision; and "
                    "affected-version evidence with source provenance."
                ),
                priority="high" if advisory_ids or unresolved_cves else "medium",
                status="suggested",
                next_action=(
                    "Establish whether the component belongs to the assessed deployment using "
                    "direct container/image, package-inventory, process, or application "
                    "mapping evidence. Correlate it with a host or service only when "
                    "that evidence identifies the runtime asset; determine whether "
                    "the exact vendor build is affected and identify an exposed entry "
                    "point for validation. Do not infer host association or exploitability "
                    "from package presence alone."
                ),
            )
        )

    # Attach explainable capability metadata to each recommendation. This is
    # advisory only: it neither checks local installation nor authorizes scope.
    for recommendation in recommendations:
        if recommendation.tool in {"host-shell", "windows-shell"}:
            shell_domain = "linux" if recommendation.tool == "host-shell" else "windows"
            selection = select_tools(
                domain=shell_domain,
                action="authenticated_check",
                preferred_tool_id=recommendation.tool,
            )
        elif recommendation.tool == "component-review":
            selection = select_tools(
                domain="dependency",
                action="passive_collection",
                preferred_tool_id=recommendation.tool,
            )
        else:
            selection = select_tools(
                domain="network",
                action="active_scan",
                preferred_tool_id=recommendation.tool,
            )
        recommendation.tool_integration_level = selection.integration_level
        profile_supported = (
            recommendation.tool == "nmap"
            and recommendation.execution_profile in {"quick_tcp", "service_detection"}
            and _recommendation_has_literal_ip_target(recommendation.target)
        )
        recommendation.tool_executable = selection.executable and profile_supported
        recommendation.tool_selection_reason = " ".join(selection.reasons)
        recommendation.tool_constraints = list(selection.constraints)
        recommendation.knowledge_base_refs = list(dict.fromkeys(
            references_for_recommendation(recommendation.objective, recommendation.tool)
            + finding_kb_refs_by_target.get(recommendation.target, [])
        ))
        if selection.selected_tool_id is None:
            recommendation.tool_selection_reason = (
                f"No registered capability matches tool {recommendation.tool!r} "
                "for the required domain and action."
            )
        elif selection.executable and not profile_supported:
            recommendation.tool_constraints.append(
                "The Nmap adapter does not implement this specific command profile; "
                "treat the command as operator guidance only."
            )
    return recommendations
