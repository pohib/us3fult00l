from vre.core.models import HostFingerprint, ServiceFingerprint
from vre.follow_up import generate_follow_up_recommendations


def test_generates_narrow_version_detection_command_for_open_service() -> None:
    recommendations = generate_follow_up_recommendations(
        [
            ServiceFingerprint(
                host="192.0.2.10",
                port=443,
                protocol="tcp",
                state="open",
                service="https",
            )
        ]
    )

    assert len(recommendations) == 2
    item = next(
        item for item in recommendations
        if item.objective == "Identify the service product and exact version"
    )
    assert item.tool == "nmap"
    assert item.command == "nmap -sV --version-light -p T:443 192.0.2.10"
    assert item.missing_data == ["product identity", "exact service version"]
    assert item.status == "suggested"
    assert item.priority == "high"
    assert item.tool_integration_level == "command_guidance"
    assert item.tool_executable is True
    assert item.execution_profile == "service_detection"
    assert "implemented APTT execution adapter" in item.tool_selection_reason


def test_does_not_recommend_active_probe_for_closed_or_filtered_ports() -> None:
    recommendations = generate_follow_up_recommendations(
        [
            ServiceFingerprint(
                host="192.0.2.10", port=22, state="closed"
            ),
            ServiceFingerprint(
                host="192.0.2.10", port=80, state="filtered"
            ),
        ]
    )

    assert recommendations == []


def test_generates_coverage_recommendation_for_host_without_services() -> None:
    recommendations = generate_follow_up_recommendations(
        [],
        [HostFingerprint(address="192.0.2.15", status="up")],
    )

    coverage = next(
        item for item in recommendations
        if item.objective == "Establish common TCP service coverage"
    )
    os_identification = next(
        item for item in recommendations
        if item.objective == "Identify the operating system and platform family"
    )
    assert coverage.command == "nmap -sT --top-ports 1000 192.0.2.15"
    assert "not proof that no ports are open" in coverage.reason
    assert os_identification.command == (
        "nmap -O --osscan-limit -Pn --max-retries 2 --host-timeout 2m 192.0.2.15"
    )
    assert os_identification.tool_executable is False
    assert "operating system family" in os_identification.missing_data




def test_windows_host_requests_read_only_os_software_and_hotfix_inventory() -> None:
    recommendations = generate_follow_up_recommendations(
        [],
        [
            HostFingerprint(
                address="192.0.2.17",
                status="up",
                os_matches=["Microsoft Windows 10 22H2"],
            )
        ],
    )

    item = next(
        item for item in recommendations
        if item.objective == "Collect Windows OS, installed-software, and hotfix inventory"
    )
    assert item.tool == "windows-shell"
    assert "Get-CimInstance Win32_OperatingSystem" in item.command
    assert "Get-ItemProperty" in item.command
    assert "Get-HotFix" in item.command
    assert r"HKLM:\Software" in item.command
    assert item.tool_integration_level == "command_guidance"
    assert item.tool_executable is False
    assert "installed application names and versions" in item.missing_data



def test_smb_and_ldap_evidence_generates_ad_domain_controller_follow_up() -> None:
    recommendations = generate_follow_up_recommendations(
        [
            ServiceFingerprint(
                host="192.0.2.18",
                port=389,
                state="open",
                service="ldap",
                product="Microsoft Active Directory LDAP",
                version="",
            ),
            ServiceFingerprint(
                host="192.0.2.18",
                port=445,
                state="open",
                service="microsoft-ds",
                product="Microsoft Windows SMB",
                version="",
            ),
        ],
        [
            HostFingerprint(
                address="192.0.2.18",
                status="up",
                os_matches=["Microsoft Windows Server"],
            )
        ],
    )

    item = next(
        item for item in recommendations
        if item.objective == "Identify Active Directory domain-controller indicators"
    )
    assert item.command == (
        "nmap -sV -Pn --script smb-os-discovery,ldap-rootdse "
        "-p T:389,445 192.0.2.18"
    )
    assert "LDAP naming contexts" in item.missing_data
    assert item.tool_executable is False


def test_smb_without_ldap_does_not_assume_active_directory() -> None:
    recommendations = generate_follow_up_recommendations(
        [
            ServiceFingerprint(
                host="192.0.2.19",
                port=445,
                state="open",
                service="microsoft-ds",
            )
        ],
        [HostFingerprint(address="192.0.2.19", status="up", os_matches=["Windows"])],
    )

    assert not any(
        item.objective == "Identify Active Directory domain-controller indicators"
        for item in recommendations
    )



def test_samba_like_ports_without_windows_evidence_do_not_assume_ad() -> None:
    recommendations = generate_follow_up_recommendations(
        [
            ServiceFingerprint(
                host="192.0.2.20", port=389, state="open", service="ldap"
            ),
            ServiceFingerprint(
                host="192.0.2.20", port=445, state="open", service="microsoft-ds"
            ),
        ],
        [
            HostFingerprint(
                address="192.0.2.20", status="up", os_matches=["Linux"]
            )
        ],
    )

    assert not any(
        item.objective == "Identify Active Directory domain-controller indicators"
        for item in recommendations
    )


def test_os_fingerprint_follow_up_is_not_repeated_when_os_evidence_exists() -> None:
    recommendations = generate_follow_up_recommendations(
        [],
        [
            HostFingerprint(
                address="192.0.2.16",
                status="up",
                os_matches=["Microsoft Windows 10 22H2"],
            )
        ],
    )

    assert not any(
        item.objective == "Identify the operating system and platform family"
        for item in recommendations
    )


def test_does_not_generate_command_for_untrusted_target_text() -> None:
    recommendations = generate_follow_up_recommendations(
        [
            ServiceFingerprint(
                host="192.0.2.10; rm -rf /",
                port=22,
                state="open",
            )
        ]
    )

    assert recommendations == []


def test_deduplicates_same_endpoint_and_objective() -> None:
    service = ServiceFingerprint(
        host="192.0.2.20", port=23, state="open", service="telnet"
    )

    recommendations = generate_follow_up_recommendations([service, service])

    assert len(recommendations) == 1
    assert recommendations[0].recommendation_id



def test_udp_recommendation_uses_udp_scan_and_port_selector() -> None:
    recommendations = generate_follow_up_recommendations(
        [
            ServiceFingerprint(
                host="192.0.2.53",
                port=53,
                protocol="udp",
                state="open",
                service="domain",
            )
        ]
    )

    version_detection = next(
        item for item in recommendations
        if item.objective == "Identify the service product and exact version"
    )
    assert version_detection.command == (
        "nmap -sU -sV --version-light -p U:53 192.0.2.53"
    )
    assert version_detection.execution_profile is None
    assert version_detection.tool_executable is False
    assert version_detection.tool_integration_level == "command_guidance"


def test_generates_protocol_specific_nmap_templates() -> None:
    cases = [
        ("https", 443, "http-title,http-headers,ssl-cert"),
        ("ssh", 22, "ssh2-enum-algos,ssh-hostkey"),
        ("microsoft-ds", 445, "smb-protocols,smb-security-mode,smb2-security-mode"),
        ("ms-wbt-server", 3389, "rdp-enum-encryption"),
        ("ldap", 389, "ldap-rootdse"),
        ("mysql", 3306, "mysql-info"),
        ("ms-sql-s", 1433, "ms-sql-info"),
        ("mongodb", 27017, "mongodb-info"),
        ("oracle-tns", 1521, "oracle-tns-version"),
        ("memcached", 11211, "memcached-info"),
    ]

    for service_name, port, scripts in cases:
        recommendations = generate_follow_up_recommendations(
            [
                ServiceFingerprint(
                    host="192.0.2.30",
                    port=port,
                    state="open",
                    service=service_name,
                    product="Known Product",
                    version="1.0",
                )
            ]
        )
        matching = [
            item for item in recommendations
            if item.objective != "Identify the service product and exact version"
        ]
        assert len(matching) == 1
        assert f"--script {scripts}" in matching[0].command
        assert f"-p T:{port}" in matching[0].command
        assert matching[0].execution_profile is None
        assert matching[0].tool_executable is False
        assert any("specific command profile" in item for item in matching[0].tool_constraints)


def test_protocol_templates_are_not_emitted_for_udp_services() -> None:
    recommendations = generate_follow_up_recommendations(
        [
            ServiceFingerprint(
                host="192.0.2.53",
                port=514,
                protocol="udp",
                state="open",
                service="syslog",
                product="Syslog Service",
                version="1.0",
            )
        ]
    )

    assert recommendations == []


def test_filtered_ports_produce_targeted_no_open_ports_follow_up() -> None:
    recommendations = generate_follow_up_recommendations(
        [ServiceFingerprint(host="192.0.2.40", port=22, state="filtered")],
        [HostFingerprint(address="192.0.2.40", status="up")],
    )

    item = next(item for item in recommendations if "filtered" in item.reason)
    assert item.command == "nmap -sT -Pn --reason -p T:22 192.0.2.40"
    assert item.priority == "high"
    assert any(
        item.objective == "Identify the operating system and platform family"
        for item in recommendations
    )


def test_closed_only_ports_trigger_bounded_coverage_check() -> None:
    recommendations = generate_follow_up_recommendations(
        [ServiceFingerprint(host="192.0.2.41", port=22, state="closed")],
        [HostFingerprint(address="192.0.2.41", status="up")],
    )

    coverage = next(
        item for item in recommendations
        if item.objective == "Investigate no-open-ports result (TCP)"
    )
    assert coverage.command == (
        "nmap -sT -Pn --reason --top-ports 1000 192.0.2.41"
    )


def test_udp_filtered_ports_use_udp_recheck() -> None:
    recommendations = generate_follow_up_recommendations(
        [
            ServiceFingerprint(
                host="192.0.2.53", port=53, protocol="udp", state="open|filtered"
            )
        ],
        [HostFingerprint(address="192.0.2.53", status="up")],
    )

    udp_recheck = next(
        item for item in recommendations
        if item.objective == "Investigate no-open-ports result (UDP)"
    )
    assert udp_recheck.command == (
        "nmap -sU -Pn --reason -p U:53 192.0.2.53"
    )


def test_linux_host_requests_package_inventory_for_distro_backport_evidence() -> None:
    from vre.core.models import ServiceResearch

    fingerprint = ServiceFingerprint(
        host="192.0.2.60",
        port=443,
        state="open",
        service="https",
        product="nginx",
        version="1.24.0",
    )
    recommendations = generate_follow_up_recommendations(
        [fingerprint],
        [
            HostFingerprint(
                address="192.0.2.60",
                status="up",
                os_matches=["Linux 6.x"],
            )
        ],
        [
            ServiceResearch(
                fingerprint=fingerprint,
                candidates=[],
                lookup_status="completed",
            )
        ],
        ["An unrelated service query failed"],
        ["NVD keyword search"],
    )

    package_recommendations = [
        item for item in recommendations if item.tool == "host-shell"
    ]
    assert len(package_recommendations) == 1
    item = package_recommendations[0]
    assert "dpkg-query" in item.command
    assert "rpm -qa" in item.command
    assert "backport/security patch status" in item.missing_data
    assert item.priority == "high"
    assert item.tool_integration_level == "command_guidance"
    assert item.tool_executable is False


def test_linux_package_inventory_is_not_blocked_by_failed_cve_research() -> None:
    from vre.core.models import ServiceResearch

    fingerprint = ServiceFingerprint(
        host="192.0.2.61",
        port=443,
        state="open",
        service="https",
        product="nginx",
        version="1.24.0",
    )
    recommendations = generate_follow_up_recommendations(
        [fingerprint],
        [HostFingerprint(address="192.0.2.61", status="up", os_matches=["Linux"])],
        [
            ServiceResearch(
                fingerprint=fingerprint,
                candidates=[],
                lookup_status="failed",
            )
        ],
        ["NVD request failed"],
        ["NVD keyword search"],
    )

    assert any(item.tool == "host-shell" for item in recommendations)


def test_generates_udp_dns_and_snmp_templates_with_udp_scan_flags() -> None:
    cases = [("domain", 53, "dns-nsid"), ("snmp", 161, "snmp-info")]
    for service_name, port, script in cases:
        recommendations = generate_follow_up_recommendations(
            [
                ServiceFingerprint(
                    host="192.0.2.70",
                    port=port,
                    protocol="udp",
                    state="open",
                    service=service_name,
                    product="Known Service",
                    version="1.0",
                )
            ]
        )
        assert len(recommendations) == 1
        assert f"nmap -sU -sV --script {script} -p U:{port}" in (
            recommendations[0].command
        )
        if service_name == "domain":
            assert (
                "aptt.network.dns.security-assessment"
                in recommendations[0].knowledge_base_refs
            )



def test_linux_package_inventory_is_independent_of_cve_lookup_state() -> None:
    from vre.core.models import ServiceResearch

    fingerprint = ServiceFingerprint(
        host="192.0.2.62",
        port=443,
        state="open",
        service="https",
        product="nginx",
        version="1.24.0",
    )
    for lookup_status in ("not_attempted", "deferred", "partial", "failed"):
        recommendations = generate_follow_up_recommendations(
            [fingerprint],
            [HostFingerprint(address="192.0.2.62", status="up", os_matches=["Linux"])],
            [
                ServiceResearch(
                    fingerprint=fingerprint,
                    candidates=[],
                    lookup_status=lookup_status,
                )
            ],
            [],
            ["NVD keyword search"],
        )
        assert any(item.tool == "host-shell" for item in recommendations)


def test_linux_package_inventory_is_marked_as_operator_command_guidance() -> None:
    from vre.core.models import ServiceResearch

    fingerprint = ServiceFingerprint(
        host="192.0.2.62",
        port=443,
        state="open",
        service="https",
        product="nginx",
        version="1.24.0",
    )
    recommendations = generate_follow_up_recommendations(
        [fingerprint],
        [HostFingerprint(address="192.0.2.62", status="up", os_matches=["Linux"])],
        [
            ServiceResearch(
                fingerprint=fingerprint,
                candidates=[],
                lookup_status="completed",
            )
        ],
        [],
        ["NVD keyword search"],
    )

    package_item = next(item for item in recommendations if item.tool == "host-shell")
    assert package_item.tool_integration_level == "command_guidance"
    assert package_item.tool_executable is False
    assert "dpkg-query" in package_item.command
    assert "aptt.endpoint.linux.security-assessment" in package_item.knowledge_base_refs
    from vre.knowledge_base import KnowledgeBase

    assert KnowledgeBase().show("aptt.endpoint.linux.security-assessment").kb_id == (
        "aptt.endpoint.linux.security-assessment"
    )



def test_follow_up_recommendations_reference_existing_knowledge_articles() -> None:
    from vre.knowledge_base import KnowledgeBase

    recommendations = generate_follow_up_recommendations(
        [
            ServiceFingerprint(
                host="192.0.2.90",
                port=443,
                state="open",
                service="https",
            )
        ],
        [HostFingerprint(address="192.0.2.90", status="up")],
    )
    by_objective = {item.objective: item for item in recommendations}

    assert "aptt.core.command-generation" in by_objective[
        "Identify the service product and exact version"
    ].knowledge_base_refs
    assert "aptt.tools.nmap.service-version" in by_objective[
        "Identify the service product and exact version"
    ].knowledge_base_refs
    assert "aptt.tools.nmap.os-detection" in by_objective[
        "Identify the operating system and platform family"
    ].knowledge_base_refs

    http_recommendation = by_objective[
        "Collect HTTP response metadata and TLS certificate details"
    ]
    assert (
        "aptt.owasp.wstg.assessment-workflow"
        in http_recommendation.knowledge_base_refs
    )
    assert (
        "aptt.network.tls.configuration-assessment"
        in http_recommendation.knowledge_base_refs
    )

    knowledge_base = KnowledgeBase()
    for recommendation in recommendations:
        for kb_id in recommendation.knowledge_base_refs:
            assert knowledge_base.show(kb_id).kb_id == kb_id


def test_active_directory_follow_up_links_to_ad_and_ldap_guides() -> None:
    from vre.knowledge_base import KnowledgeBase

    recommendations = generate_follow_up_recommendations(
        [
            ServiceFingerprint(
                host="192.0.2.91",
                port=445,
                protocol="tcp",
                state="open",
                service="microsoft-ds",
            ),
            ServiceFingerprint(
                host="192.0.2.91",
                port=389,
                protocol="tcp",
                state="open",
                service="ldap",
            ),
            ServiceFingerprint(
                host="192.0.2.91",
                port=3389,
                protocol="tcp",
                state="open",
                service="ms-wbt-server",
            ),
        ],
        [
            HostFingerprint(
                address="192.0.2.91", status="up", os_matches=["Windows Server"]
            )
        ],
    )
    ad_recommendation = next(
        item for item in recommendations
        if item.objective == "Identify Active Directory domain-controller indicators"
    )
    assert (
        "aptt.endpoint.active-directory.security-assessment"
        in ad_recommendation.knowledge_base_refs
    )
    assert (
        "aptt.identity.ldap.signing-channel-binding"
        in ad_recommendation.knowledge_base_refs
    )
    assert (
        "aptt.tools.netexec.ldap-active-directory"
        in ad_recommendation.knowledge_base_refs
    )
    assert (
        "aptt.tools.impacket.ldap-kerberos"
        in ad_recommendation.knowledge_base_refs
    )
    assert (
        "aptt.tools.bloodhound.ad-assessment"
        in ad_recommendation.knowledge_base_refs
    )
    from vre.kb_references import references_for_recommendation

    assert (
        "aptt.tools.netexec.smb-assessment"
        in references_for_recommendation(
            "Identify SMB protocol and security configuration", "nmap"
        )
    )
    rdp_recommendation = next(
        item for item in recommendations
        if item.objective == "Identify RDP security and encryption configuration"
    )
    assert (
        "aptt.endpoint.windows.security-assessment"
        in rdp_recommendation.knowledge_base_refs
    )
    kb = KnowledgeBase()
    for recommendation in recommendations:
        for kb_id in recommendation.knowledge_base_refs:
            assert kb.show(kb_id).kb_id == kb_id



def test_hostname_service_detection_remains_command_guidance_until_scope_bound() -> None:
    recommendations = generate_follow_up_recommendations(
        [
            ServiceFingerprint(
                host="app.example.test",
                port=443,
                protocol="tcp",
                state="open",
                service="https",
            )
        ]
    )

    version_detection = next(
        item for item in recommendations
        if item.objective == "Identify the service product and exact version"
    )
    assert version_detection.command == (
        "nmap -sV --version-light -p T:443 app.example.test"
    )
    assert version_detection.execution_profile == "service_detection"
    assert version_detection.tool_integration_level == "command_guidance"
    assert version_detection.tool_executable is False
    assert any(
        "specific command profile" in item
        for item in version_detection.tool_constraints
    )


def test_host_service_correlation_normalizes_ipv6_and_dns_names() -> None:
    ipv6 = generate_follow_up_recommendations(
        [
            ServiceFingerprint(
                host="2001:0db8:0:0:0:0:0:10",
                port=443,
                state="open",
                service="https",
                product="nginx",
                version="1.24",
            )
        ],
        [
            HostFingerprint(
                address="2001:db8::10",
                status="up",
                os_matches=["Linux"],
            )
        ],
    )
    assert any(
        item.objective == "Collect Linux distribution and package inventory"
        for item in ipv6
    )

    dns = generate_follow_up_recommendations(
        [
            ServiceFingerprint(
                host="APP.Example.Test.",
                port=445,
                state="open",
                service="microsoft-ds",
            ),
            ServiceFingerprint(
                host="app.example.test",
                port=389,
                state="open",
                service="ldap",
            ),
        ],
        [
            HostFingerprint(
                address="app.example.test",
                status="up",
                os_matches=["Windows Server"],
            )
        ],
    )
    assert any(
        item.objective == "Identify Active Directory domain-controller indicators"
        for item in dns
    )


def test_host_service_correlation_uses_observed_hostname_alias() -> None:
    recommendations = generate_follow_up_recommendations(
        [
            ServiceFingerprint(
                host="dc01.example.test",
                port=389,
                state="open",
                service="ldap",
            ),
            ServiceFingerprint(
                host="dc01.example.test",
                port=445,
                state="open",
                service="microsoft-ds",
            ),
        ],
        [
            HostFingerprint(
                address="192.0.2.90",
                hostname="DC01.Example.Test.",
                status="up",
                os_matches=["Microsoft Windows Server"],
            )
        ],
    )

    ad = next(
        item for item in recommendations
        if item.objective == "Identify Active Directory domain-controller indicators"
    )
    assert ad.target == "192.0.2.90"
    assert "-p T:389,445 192.0.2.90" in ad.command


def test_linux_package_follow_up_uses_unknown_service_cve_candidates() -> None:
    from vre.core.models import ServiceResearch, VulnerabilityCandidate

    fingerprint = ServiceFingerprint(
        host="192.0.2.63",
        port=443,
        state="open",
        service="https",
        product="nginx",
        version="1.24.0",
    )
    research = ServiceResearch(
        fingerprint=fingerprint,
        candidates=[
            VulnerabilityCandidate(
                cve_id="CVE-2025-12345",
                affected="unknown",
                confidence="low",
            )
        ],
        lookup_status="completed",
    )

    recommendations = generate_follow_up_recommendations(
        [fingerprint],
        [HostFingerprint(address="192.0.2.63", status="up", os_matches=["Linux"])],
        [research],
        [],
        ["NVD CPE"],
    )
    package = next(item for item in recommendations if item.tool == "host-shell")

    assert "CVE-2025-12345" in package.reason
    assert "applicability remains unknown" in package.reason
    assert "CVE-2025-12345" in " ".join(package.missing_data)
    assert "vendor security advisories" in package.next_action
    assert "NVD CPE" in package.reason
    assert research.candidates[0].affected == "unknown"


def test_incomplete_service_research_is_not_treated_as_no_vulnerabilities() -> None:
    from vre.core.models import ServiceResearch

    fingerprint = ServiceFingerprint(
        host="192.0.2.64",
        port=443,
        state="open",
        service="https",
        product="nginx",
        version="1.24.0",
    )
    research = ServiceResearch(
        fingerprint=fingerprint,
        candidates=[],
        lookup_status="deferred",
    )

    recommendations = generate_follow_up_recommendations(
        [fingerprint],
        [HostFingerprint(address="192.0.2.64", status="up", os_matches=["Linux"])],
        [research],
        ["NVD request timed out"],
        ["NVD CPE"],
    )
    package = next(item for item in recommendations if item.tool == "host-shell")

    assert "research is incomplete" in package.reason
    assert "not evidence" in package.reason
    assert (
        "complete vulnerability-intelligence lookup for affected services"
        in package.missing_data
    )
    assert "source warnings" in package.next_action
    assert "NVD CPE" in package.reason


def test_completed_lookup_without_cve_candidates_is_not_a_clean_bill_of_health() -> None:
    from vre.core.models import ServiceResearch

    fingerprint = ServiceFingerprint(
        host="192.0.2.65",
        port=443,
        state="open",
        service="https",
        product="nginx",
        version="1.24.0",
    )
    research = ServiceResearch(
        fingerprint=fingerprint,
        candidates=[],
        lookup_status="completed",
    )

    recommendations = generate_follow_up_recommendations(
        [fingerprint],
        [HostFingerprint(address="192.0.2.65", status="up", os_matches=["Linux"])],
        [research],
        [],
        ["NVD CPE"],
    )
    package = next(item for item in recommendations if item.tool == "host-shell")

    assert "completed without returning CVE candidates" in package.reason
    assert "not proof" in package.reason
    assert "vendor advisory and installed-package/software correlation" in (
        " ".join(package.missing_data)
    )
    assert "broaden research beyond NVD" in package.next_action


def test_open_service_without_research_identity_requests_better_fingerprint() -> None:
    from vre.core.models import ServiceResearch

    fingerprint = ServiceFingerprint(
        host="192.0.2.66",
        port=443,
        state="open",
        service="https",
    )
    research = ServiceResearch(
        fingerprint=fingerprint,
        candidates=[],
        lookup_status="not_attempted",
    )

    recommendations = generate_follow_up_recommendations(
        [fingerprint],
        [HostFingerprint(address="192.0.2.66", status="up", os_matches=["Linux"])],
        [research],
        [],
        [],
    )
    package = next(item for item in recommendations if item.tool == "host-shell")

    assert "lookup was not attempted" in package.reason
    assert "usable CPE or product/version identity" in package.reason
    assert "exact service product, version, or supported CPE identity" in (
        package.missing_data
    )
    assert "version-detection result" in package.next_action


def test_scanner_cve_findings_feed_host_package_research_gap() -> None:
    from vre.core.models import Finding, VulnerabilityCandidate

    host = HostFingerprint(address="192.0.2.88", status="up", os_matches=["Linux"])
    finding = Finding(
        source="nuclei",
        title="Outdated component detected",
        host="192.0.2.88",
        cve_ids=["CVE-2025-12345"],
        severity="high",
    )
    recommendations = generate_follow_up_recommendations(
        [], [host], [], [], [], [finding],
        [VulnerabilityCandidate(cve_id="CVE-2025-12345", affected="unknown")],
    )
    package = next(item for item in recommendations if item.tool == "host-shell")

    assert "CVE-2025-12345" in package.reason
    assert "not proof of host-level exploitability" in package.reason
    assert any("CVE-2025-12345" in item for item in package.missing_data)
    assert "unconfirmed" in package.next_action


def test_scanner_finding_preserves_cwe_alongside_cve_candidate() -> None:
    from vre.core.models import Finding

    host = HostFingerprint(
        address="192.0.2.99",
        status="up",
        os_matches=["Linux"],
    )
    finding = Finding(
        source="nuclei",
        title="Outdated component with authorization weakness",
        host="192.0.2.99",
        cve_ids=["CVE-2025-67890"],
        cwe_ids=["CWE-284"],
    )
    recommendations = generate_follow_up_recommendations(
        [], [host], [], [], [], [finding]
    )
    package = next(item for item in recommendations if item.tool == "host-shell")

    assert "CVE-2025-67890" in package.reason
    assert "CWE-284" in package.reason
    assert "independently of CVE applicability" in package.reason
    assert "does not by itself confirm" in package.reason

def test_scanner_finding_without_matching_host_is_not_cross_correlated() -> None:
    from vre.core.models import Finding

    host = HostFingerprint(address="192.0.2.89", status="up", os_matches=["Linux"])
    finding = Finding(
        source="nuclei", title="Potential issue", host="192.0.2.90",
        cve_ids=["CVE-2025-12345"],
    )
    recommendations = generate_follow_up_recommendations(
        [], [host], [], [], [], [finding]
    )
    package = next(item for item in recommendations if item.tool == "host-shell")

    assert "CVE-2025-12345" not in package.reason
    assert not any("CVE-2025-12345" in item for item in package.missing_data)


def test_closed_service_research_does_not_create_host_research_gap() -> None:
    from vre.core.models import ServiceResearch

    fingerprint = ServiceFingerprint(
        host="192.0.2.67",
        port=443,
        state="closed",
        service="https",
    )
    research = ServiceResearch(
        fingerprint=fingerprint,
        candidates=[],
        lookup_status="not_attempted",
    )

    recommendations = generate_follow_up_recommendations(
        [],
        [HostFingerprint(address="192.0.2.67", status="up", os_matches=["Linux"])],
        [research],
        [],
        [],
    )
    package = next(item for item in recommendations if item.tool == "host-shell")

    assert "lookup was not attempted" not in package.reason
    assert "completed without returning CVE candidates" not in package.reason



def test_scanner_cve_finding_correlates_by_matched_url_hostname() -> None:
    from vre.core.models import Finding

    host = HostFingerprint(
        address="192.0.2.91",
        hostname="app.example.test",
        status="up",
        os_matches=["Linux"],
    )
    finding = Finding(
        source="nuclei",
        title="Outdated component detected",
        matched_at="https://app.example.test:8443/admin/login",
        cve_ids=["CVE-2025-54321"],
    )
    recommendations = generate_follow_up_recommendations(
        [], [host], [], [], [], [finding]
    )
    package = next(item for item in recommendations if item.tool == "host-shell")

    assert "CVE-2025-54321" in package.reason
    assert any("CVE-2025-54321" in item for item in package.missing_data)


def test_scanner_cve_finding_with_unrelated_matched_url_is_not_correlated() -> None:
    from vre.core.models import Finding

    host = HostFingerprint(
        address="192.0.2.92",
        hostname="app.example.test",
        status="up",
        os_matches=["Linux"],
    )
    finding = Finding(
        source="nuclei",
        title="Potential issue",
        matched_at="https://other.example.test/path",
        cve_ids=["CVE-2025-54322"],
    )
    recommendations = generate_follow_up_recommendations(
        [], [host], [], [], [], [finding]
    )
    package = next(item for item in recommendations if item.tool == "host-shell")

    assert "CVE-2025-54322" not in package.reason
    assert not any("CVE-2025-54322" in item for item in package.missing_data)


def test_scanner_cve_finding_rejects_non_http_matched_url_for_correlation() -> None:
    from vre.core.models import Finding

    host = HostFingerprint(
        address="192.0.2.93",
        hostname="app.example.test",
        status="up",
        os_matches=["Linux"],
    )
    finding = Finding(
        source="scanner",
        title="Potential issue",
        matched_at="file://app.example.test/etc/passwd",
        cve_ids=["CVE-2025-54323"],
    )
    recommendations = generate_follow_up_recommendations(
        [], [host], [], [], [], [finding]
    )
    package = next(item for item in recommendations if item.tool == "host-shell")

    assert "CVE-2025-54323" not in package.reason


def test_scanner_cwe_finding_creates_component_and_validation_gaps() -> None:
    from vre.core.models import Finding

    host = HostFingerprint(
        address="192.0.2.94",
        hostname="app.example.test",
        status="up",
        os_matches=["Linux"],
    )
    finding = Finding(
        source="zap",
        title="Missing anti-CSRF protection",
        host="192.0.2.94",
        cwe_ids=["CWE-352"],
    )
    recommendations = generate_follow_up_recommendations(
        [], [host], [], [], [], [finding]
    )
    package = next(item for item in recommendations if item.tool == "host-shell")

    assert "CWE-352" in package.reason
    assert "Scanner source(s): zap" in package.reason
    assert "does not establish" in package.reason
    assert "aptt.cwe.selection-mapping" in package.knowledge_base_refs
    assert "aptt.vuln.csrf" in package.knowledge_base_refs
    assert "CSRF controls" in package.next_action
    assert "wording-based CWE hypothesis" not in package.reason
    assert any(
        item.endswith("exact affected component, version, and configuration")
        for item in package.missing_data
    )
    assert any("request/response evidence" in item for item in package.missing_data)
    assert "focused non-destructive validation" in package.next_action


def test_multiple_scanner_findings_aggregate_provenance_without_cross_host_leakage() -> None:
    from vre.core.models import Finding

    host = HostFingerprint(
        address="192.0.2.97",
        hostname="app.example.test",
        status="up",
        os_matches=["Linux"],
    )
    findings = [
        Finding(
            source="zap",
            finding_id="zap-352",
            title="Missing anti-CSRF protection",
            host="192.0.2.97",
            cwe_ids=["CWE-352"],
        ),
        Finding(
            source="nuclei",
            finding_id="nuclei-284",
            title="Authorization policy weakness",
            matched_at="https://app.example.test/admin",
            cwe_ids=["CWE-284"],
        ),
        Finding(
            source="zap",
            finding_id="zap-352",
            title="Missing anti-CSRF protection",
            host="192.0.2.97",
            cwe_ids=["CWE-352"],
        ),
        Finding(
            source="burp",
            finding_id="burp-other-host",
            title="Unrelated host finding",
            host="other.example.test",
            cwe_ids=["CWE-639"],
        ),
    ]

    recommendations = generate_follow_up_recommendations(
        [], [host], [], [], [], findings
    )
    package = next(item for item in recommendations if item.tool == "host-shell")

    assert "CWE-352" in package.reason
    assert "CWE-284" in package.reason
    assert "Scanner source(s): nuclei, zap" in package.reason
    assert "zap-352" in package.reason
    assert "nuclei-284" in package.reason
    assert "Missing anti-CSRF protection" in package.reason
    assert "Authorization policy weakness" in package.reason
    assert "Unrelated host finding" not in package.reason
    assert "burp-other-host" not in package.reason


def test_burp_xml_import_flows_into_host_finding_planner_context() -> None:
    from vre.core.models import ScanInput
    from vre.input.parser import parse_scan

    host = HostFingerprint(
        address="192.0.2.98",
        hostname="app.example.test",
        status="up",
        os_matches=["Linux"],
    )
    report = """<?xml version="1.0"?>
    <issues burpVersion="2026.1">
      <issue>
        <serialNumber>77</serialNumber>
        <type>10410</type>
        <name>Weak authorization check</name>
        <host ip="192.0.2.98">https://app.example.test</host>
        <path>/admin</path>
        <severity>High</severity>
        <confidence>Certain</confidence>
        <issueBackground>Potential CWE-639 authorization weakness.</issueBackground>
      </issue>
    </issues>"""
    parsed = parse_scan(ScanInput(raw_text=report))
    recommendations = generate_follow_up_recommendations(
        [], [host], [], [], [], parsed.findings
    )
    package = next(item for item in recommendations if item.tool == "host-shell")

    assert parsed.findings[0].source == "burp"
    assert parsed.findings[0].finding_id == "10410"
    assert parsed.findings[0].cwe_ids == ["CWE-639"]
    assert "CWE-639" in package.reason
    assert "Scanner source(s): burp" in package.reason
    assert "10410" in package.reason
    assert "https://app.example.test/admin" in package.reason
    assert "request/response evidence" in " ".join(package.missing_data)


def test_generic_scanner_finding_is_preserved_as_unverified_host_lead() -> None:
    from vre.core.models import Finding

    host = HostFingerprint(
        address="192.0.2.95",
        hostname="app.example.test",
        status="up",
        os_matches=["Linux"],
    )
    finding = Finding(
        source="burp",
        title="Interesting response behavior",
        host="192.0.2.95",
    )
    recommendations = generate_follow_up_recommendations(
        [], [host], [], [], [], [finding]
    )
    package = next(item for item in recommendations if item.tool == "host-shell")

    assert "no CVE or CWE identifier" in package.reason
    assert "Interesting response behavior" in package.reason
    assert "original scanner request/response" in " ".join(package.missing_data)
    assert "focused validation" in package.next_action

def test_zap_xml_import_flows_into_host_finding_planner_context() -> None:
    from vre.input.zap import parse_zap_xml

    host = HostFingerprint(
        address="192.0.2.96",
        hostname="app.example.test",
        status="up",
        os_matches=["Linux"],
    )
    report = """<?xml version="1.0"?>
    <OWASPZAPReport>
      <site name="https://app.example.test">
        <alerts>
          <alertitem>
            <pluginid>40012</pluginid>
            <alert>Anti-CSRF Tokens Check</alert>
            <desc>Missing anti-CSRF protection on a state-changing request.</desc>
            <riskcode>2</riskcode>
            <cweid>352</cweid>
            <instances>
              <instance>
                <uri>https://app.example.test/account/email</uri>
              </instance>
            </instances>
          </alertitem>
        </alerts>
      </site>
    </OWASPZAPReport>
    """
    parsed = parse_zap_xml(report)
    recommendations = generate_follow_up_recommendations(
        [], [host], [], [], [], parsed.findings
    )
    package = next(item for item in recommendations if item.tool == "host-shell")

    assert parsed.findings[0].matched_at == "https://app.example.test/account/email"
    assert "CWE-352" in package.reason
    assert any("request/response evidence" in item for item in package.missing_data)


def test_nuclei_json_import_flows_into_host_finding_planner_context() -> None:
    import json

    from vre.input.nuclei import parse_nuclei_json

    host = HostFingerprint(
        address="192.0.2.97",
        hostname="api.example.test",
        status="up",
        os_matches=["Linux"],
    )
    payload = {
        "template-id": "generic-auth-check",
        "host": "api.example.test",
        "matched-at": "https://api.example.test/admin/login",
        "info": {
            "name": "Unexpected administrative response",
            "severity": "medium",
            "classification": {"cwe-id": ["CWE-284"]},
        },
    }
    parsed = parse_nuclei_json(json.dumps(payload))
    recommendations = generate_follow_up_recommendations(
        [], [host], [], [], [], parsed.findings
    )
    package = next(item for item in recommendations if item.tool == "host-shell")

    assert parsed.findings[0].matched_at == "https://api.example.test/admin/login"
    assert "CWE-284" in package.reason
    assert "Unexpected administrative response" in package.reason



def test_cwe_indicator_rules_create_unconfirmed_hypotheses_and_kb_links() -> None:
    from vre.core.models import Finding
    from vre.cwe_intelligence import infer_cwe_hypotheses, references_for_hypotheses

    findings = [
        Finding(source="zap", title="Potential cross-site scripting (XSS)",
                description="Reflected input observed in an HTML response.", host="192.0.2.111"),
        Finding(source="burp", title="Broken object-level authorization",
                description="Object ID is accepted in a request.", host="192.0.2.111"),
    ]
    hypotheses = infer_cwe_hypotheses(findings)
    refs = references_for_hypotheses(hypotheses)

    assert [item.cwe_id for item in hypotheses] == ["CWE-639", "CWE-79"]
    assert all(item.missing_evidence and item.validation_guidance for item in hypotheses)
    assert "aptt.cwe.selection-mapping" in refs
    assert "aptt.vuln.idor-bola" in refs
    assert "aptt.vuln.xss" in refs


def test_cwe_taxonomy_baseline_is_explicit_and_versioned() -> None:
    from vre.core.models import Finding
    from vre.cwe_intelligence import (
        CWE_LIST_VERSION,
        extract_cwe_list_version,
        infer_cwe_hypotheses,
    )

    inferred = infer_cwe_hypotheses(
        [Finding(source="nuclei", title="Potential server-side request forgery")]
    )
    assert CWE_LIST_VERSION == "5.0"
    assert len(inferred) == 1
    assert inferred[0].cwe_id == "CWE-918"
    assert inferred[0].cwe_list_version == CWE_LIST_VERSION
    assert extract_cwe_list_version(
        Finding(
            source="scanner",
            title="Explicit scanner classification",
            raw={"cwe_list_version": "4.21"},
        )
    ) == "4.21"
    assert extract_cwe_list_version(
        Finding(
            source="scanner",
            title="No scanner version",
            raw={"cwe_list_version": "current"},
        )
    ) is None


def test_cwe_id_normalization_rejects_non_identifiers_and_maps_known_articles() -> None:
    from vre.cwe_intelligence import normalize_cwe_id, references_for_cwe_ids

    assert normalize_cwe_id(" cWe-00352 ") == "CWE-352"
    assert normalize_cwe_id("CWE-352 extra") is None
    assert normalize_cwe_id("352") is None
    assert references_for_cwe_ids(["CWE-352", "CWE-639", "CWE-999999"]) == [
        "aptt.cwe.selection-mapping", "aptt.vuln.csrf", "aptt.vuln.idor-bola",
    ]


def test_planner_infers_cwe_candidate_without_promoting_it_to_confirmed() -> None:
    from vre.core.models import Finding

    host = HostFingerprint(address="192.0.2.112", hostname="app.example.test",
                           status="up", os_matches=["Linux"])
    finding = Finding(
        source="zap", title="Potential SSRF in URL fetch parameter",
        host="192.0.2.112",
        description="Server-side request behavior may be influenced by the supplied URL.",
    )
    recommendations = generate_follow_up_recommendations([], [host], [], [], [], [finding])
    package = next(item for item in recommendations if item.tool == "host-shell")

    assert "CWE-918 (Server-side request forgery)" in package.reason
    assert "not explicit scanner classifications" in package.reason
    assert any("controlled callback evidence" in item for item in package.missing_data)
    assert "aptt.cwe.selection-mapping" in package.knowledge_base_refs
    assert "aptt.vuln.ssrf" in package.knowledge_base_refs
    assert package.status == "suggested"



def test_cwe_hypothesis_preserves_each_finding_provenance() -> None:
    from vre.core.models import Finding
    from vre.cwe_intelligence import infer_cwe_hypotheses

    findings = [
        Finding(source="zap", finding_id="zap-79", title="Potential cross-site scripting",
                host="192.0.2.120", matched_at="https://app.example.test/search"),
        Finding(source="burp", finding_id="burp-79", title="Reflected XSS candidate",
                host="192.0.2.120", port=443,
                matched_at="https://app.example.test/profile"),
    ]
    xss = next(item for item in infer_cwe_hypotheses(findings) if item.cwe_id == "CWE-79")

    assert xss.confidence == "low"
    assert len(xss.evidence_provenance) == 2
    assert any(
        "source=zap" in item and "finding_id=zap-79" in item
        for item in xss.evidence_provenance
    )
    assert any(
        "source=burp" in item and "finding_id=burp-79" in item
        for item in xss.evidence_provenance
    )
    assert any(
        "location=https://app.example.test/search" in item
        for item in xss.evidence_provenance
    )
    assert all("matched_field=title" in item for item in xss.evidence_provenance)


def test_planner_exposes_cwe_specific_provenance_without_cross_host_leakage() -> None:
    from vre.core.models import Finding

    host = HostFingerprint(address="192.0.2.121", hostname="app.example.test",
                           status="up", os_matches=["Linux"])
    findings = [
        Finding(source="zap", finding_id="zap-ssrf", title="Potential SSRF in URL fetch parameter",
                host="192.0.2.121", matched_at="https://app.example.test/fetch"),
        Finding(source="burp", finding_id="burp-xss", title="Potential cross-site scripting",
                host="192.0.2.121", matched_at="https://app.example.test/search"),
        Finding(source="nuclei", finding_id="other-host", title="Potential SQL injection",
                host="other.example.test"),
    ]
    recommendations = generate_follow_up_recommendations([], [host], [], [], [], findings)
    package = next(item for item in recommendations if item.tool == "host-shell")

    assert "CWE-918: source=zap; finding_id=zap-ssrf" in package.reason
    assert "CWE-79: source=burp; finding_id=burp-xss" in package.reason
    assert "other-host" not in package.reason
    assert "inferred confidence is low" in package.reason


def test_authorization_weakness_rules_distinguish_missing_incorrect_and_idor() -> None:
    from vre.core.models import Finding
    from vre.cwe_intelligence import infer_cwe_hypotheses, references_for_hypotheses

    findings = [
        Finding(
            source="zap",
            finding_id="missing-auth",
            title="Missing authorization check on export operation",
            host="192.0.2.130",
        ),
        Finding(
            source="burp",
            finding_id="incorrect-auth",
            title="Incorrect authorization logic for tenant role",
            host="192.0.2.130",
        ),
        Finding(
            source="nuclei",
            finding_id="idor",
            title="Broken object-level authorization",
            host="192.0.2.130",
        ),
    ]

    hypotheses = infer_cwe_hypotheses(findings)
    by_id = {item.cwe_id: item for item in hypotheses}

    assert set(by_id) == {"CWE-639", "CWE-862", "CWE-863"}
    assert by_id["CWE-862"].label == "Missing authorization"
    assert by_id["CWE-863"].label == "Incorrect authorization"
    assert by_id["CWE-639"].label == "Authorization bypass through user-controlled object key"
    assert all(item.confidence == "low" for item in hypotheses)
    assert all(item.missing_evidence for item in hypotheses)
    assert all(item.validation_guidance for item in hypotheses)
    assert len(by_id["CWE-862"].evidence_provenance) == 1
    assert "finding_id=missing-auth" in by_id["CWE-862"].evidence_provenance[0]
    assert "finding_id=incorrect-auth" in by_id["CWE-863"].evidence_provenance[0]
    assert "finding_id=idor" in by_id["CWE-639"].evidence_provenance[0]
    assert references_for_hypotheses(hypotheses).count("aptt.vuln.authorization") == 1


def test_generic_authorization_wording_does_not_force_specific_cwe_mapping() -> None:
    from vre.core.models import Finding
    from vre.cwe_intelligence import infer_cwe_hypotheses

    finding = Finding(
        source="manual",
        title="Authorization review",
        description="Review authorization behavior for all application roles.",
        host="192.0.2.131",
    )

    assert infer_cwe_hypotheses([finding]) == []


def test_explicit_authorization_cwe_ids_reach_planner_guidance_and_kb() -> None:
    from vre.core.models import Finding
    from vre.knowledge_base import KnowledgeBase

    host = HostFingerprint(
        address="192.0.2.132", status="up", os_matches=["Linux"]
    )
    findings = [
        Finding(
            source="zap", finding_id="missing-auth",
            title="Authorization check missing on export",
            host="192.0.2.132", cwe_ids=["CWE-862"],
        ),
        Finding(
            source="burp", finding_id="incorrect-auth",
            title="Tenant authorization policy mismatch",
            host="192.0.2.132", cwe_ids=["CWE-863"],
        ),
        Finding(
            source="nuclei", finding_id="idor",
            title="Object-level authorization bypass",
            host="192.0.2.132", cwe_ids=["CWE-639"],
        ),
    ]

    recommendations = generate_follow_up_recommendations(
        [], [host], [], [], [], findings
    )
    package = next(item for item in recommendations if item.tool == "host-shell")

    assert "CWE-639, CWE-862, CWE-863" in package.reason
    assert "Deterministic wording-based CWE" not in package.reason
    assert "A CWE classification does not establish" in package.reason
    assert "Compare the same protected operation" in package.next_action
    assert "Build a principal/action/resource matrix" in package.next_action
    assert "Compare access to a synthetic object" in package.next_action
    assert "aptt.vuln.authorization" in package.knowledge_base_refs
    assert "aptt.vuln.idor-bola" in package.knowledge_base_refs
    assert package.status == "suggested"

    kb = KnowledgeBase()
    assert kb.show("aptt.vuln.authorization").kb_id == "aptt.vuln.authorization"
    assert kb.show("aptt.vuln.idor-bola").kb_id == "aptt.vuln.idor-bola"



def test_extended_cwe_rules_cover_xml_upload_template_and_redirect_weaknesses() -> None:
    from vre.core.models import Finding
    from vre.cwe_intelligence import infer_cwe_hypotheses, references_for_hypotheses

    findings = [
        Finding(source="zap", finding_id="xml-entity", title="XXE external entity resolution"),
        Finding(source="burp", finding_id="upload", title="Unrestricted file upload endpoint"),
        Finding(source="nuclei", finding_id="ssti", title="Server-side template injection"),
        Finding(source="manual", finding_id="redirect", title="Open redirect via returnUrl"),
    ]
    hypotheses = infer_cwe_hypotheses(findings)
    by_id = {item.cwe_id: item for item in hypotheses}

    assert set(by_id) == {"CWE-434", "CWE-601", "CWE-611", "CWE-1336"}
    assert all(item.confidence == "low" for item in hypotheses)
    assert all(item.missing_evidence and item.validation_guidance for item in hypotheses)
    assert "finding_id=xml-entity" in by_id["CWE-611"].evidence_provenance[0]
    assert "finding_id=upload" in by_id["CWE-434"].evidence_provenance[0]
    assert "aptt.vuln.xxe" in references_for_hypotheses(hypotheses)
    assert "aptt.vuln.file-upload" in references_for_hypotheses(hypotheses)
    assert "aptt.vuln.ssti" in references_for_hypotheses(hypotheses)


def test_extended_cwe_rules_cover_session_and_credential_weaknesses() -> None:
    from vre.core.models import Finding
    from vre.cwe_intelligence import infer_cwe_hypotheses, references_for_hypotheses

    findings = [
        Finding(source="burp", finding_id="fixation", title="Session fixation after login"),
        Finding(source="zap", finding_id="expiry", title="Expired session remains valid"),
        Finding(source="semgrep", finding_id="hardcoded", title="Hard-coded credentials in source"),
        Finding(
            source="scanner", finding_id="password-plaintext",
            title="Password stored in plaintext",
        ),
        Finding(
            source="scanner", finding_id="credential-transport",
            title="Insecure credential transport",
        ),
        Finding(
            source="scanner", finding_id="missing-auth",
            title="Missing authentication for critical function",
        ),
    ]
    hypotheses = infer_cwe_hypotheses(findings)
    by_id = {item.cwe_id: item for item in hypotheses}

    assert set(by_id) == {"CWE-256", "CWE-306", "CWE-384", "CWE-522", "CWE-613", "CWE-798"}
    assert all(item.confidence == "low" for item in hypotheses)
    refs = references_for_hypotheses(hypotheses)
    assert "aptt.vuln.authentication" in refs
    assert "aptt.vuln.session-management" in refs


def test_extended_cwe_rules_cover_command_injection_error_and_cross_domain_policy() -> None:
    from vre.core.models import Finding
    from vre.cwe_intelligence import infer_cwe_hypotheses

    findings = [
        Finding(source="scanner", finding_id="cmd", title="OS command injection vulnerability"),
        Finding(source="scanner", finding_id="trace", title="Stack trace disclosure on error"),
        Finding(
            source="scanner", finding_id="policy",
            title="Content Security Policy allows untrusted domains",
        ),
        Finding(source="scanner", finding_id="data", title="Sensitive data exposure"),
    ]
    hypotheses = infer_cwe_hypotheses(findings)
    by_id = {item.cwe_id: item for item in hypotheses}

    assert set(by_id) == {"CWE-78", "CWE-200", "CWE-209", "CWE-942"}
    assert all(item.confidence == "low" for item in hypotheses)
    assert all(item.evidence_provenance for item in hypotheses)


def test_extended_cwe_rules_do_not_map_generic_security_review_language() -> None:
    from vre.core.models import Finding
    from vre.cwe_intelligence import infer_cwe_hypotheses

    finding = Finding(
        source="manual",
        title="Review session, upload, XML, credentials, CORS, and redirects",
        description="Perform a general security review of these features.",
    )

    assert infer_cwe_hypotheses([finding]) == []



def test_permissive_cors_wording_is_not_misclassified_as_cwe_942() -> None:
    from vre.core.models import Finding
    from vre.cwe_intelligence import infer_cwe_hypotheses

    finding = Finding(
        source="scanner",
        finding_id="cors-only",
        title="Permissive CORS configuration with wildcard origin",
    )

    assert "CWE-942" not in {
        item.cwe_id for item in infer_cwe_hypotheses([finding])
    }



def test_explicit_extended_cwe_ids_resolve_to_existing_kb_articles() -> None:
    from vre.cwe_intelligence import references_for_cwe_ids
    from vre.knowledge_base import KnowledgeBase

    references = references_for_cwe_ids(
        ["CWE-256", "CWE-434", "CWE-611", "CWE-1336", "CWE-942"]
    )
    kb = KnowledgeBase()

    assert "aptt.vuln.authentication" in references
    assert "aptt.vuln.file-upload" in references
    assert "aptt.vuln.xxe" in references
    assert "aptt.vuln.ssti" in references
    assert "aptt.cwe.selection-mapping" in references
    for reference in references:
        assert kb.show(reference).kb_id == reference



def test_planner_consumes_persisted_cwe_hypotheses_and_component_gaps() -> None:
    from vre.core.cwe_records import CweComponentContext, CweHypothesisRecord
    from vre.core.findings import stable_finding_id
    from vre.core.models import Finding, HostFingerprint

    host = HostFingerprint(
        address="192.0.2.210", status="up", os_matches=["Linux"]
    )
    finding = Finding(
        source="trivy",
        finding_id="django-component-finding",
        title="Component security weakness candidate",
        host="192.0.2.210",
        matched_at="/opt/app/requirements.txt",
        raw={
            "package": "django",
            "installed_version": "5.1.4",
            "ecosystem": "python",
        },
    )
    hypothesis = CweHypothesisRecord(
        engagement_id="12345678-1234-5678-1234-567812345678",
        finding_id=stable_finding_id(finding),
        cwe_id="CWE-79",
        cwe_name="Cross-site scripting",
        mapping_source="deterministic",
        rationale="Persisted candidate from scanner evidence.",
        confidence="low",
        status="needs_evidence",
        missing_evidence=["Verify the actual browser output encoding path."],
        validation_guidance=["Trace input to the rendered browser sink."],
        component_context=[
            CweComponentContext(
                name="django",
                version="5.1.4",
                ecosystem="python",
                location="/opt/app/requirements.txt",
                source_fields=["package", "installed_version", "ecosystem"],
            )
        ],
        created_by="test-analyst",
    )

    recommendations = generate_follow_up_recommendations(
        [], [host], [], [], [], [finding], [], [hypothesis]
    )
    host_recommendation = next(
        item for item in recommendations if item.tool == "host-shell"
    )

    assert "CWE-79" in host_recommendation.reason
    assert "status=needs_evidence" in host_recommendation.reason
    assert "confidence=low" in host_recommendation.reason
    assert "django version 5.1.4 (python)" in host_recommendation.reason
    assert "Verify the actual browser output encoding path." in host_recommendation.missing_data
    assert "Trace input to the rendered browser sink." in host_recommendation.next_action



def test_planner_creates_component_review_for_osv_advisory_without_host_guess() -> None:
    from vre.core.models import (
        ComponentAdvisory,
        ComponentFingerprint,
        ComponentResearch,
    )

    component = ComponentFingerprint(
        name="django",
        version="5.1.4",
        purl="pkg:pypi/django@5.1.4",
        ecosystem="PyPI",
        source_format="cyclonedx",
    )
    research = ComponentResearch(
        component=component,
        advisories=[
            ComponentAdvisory(
                advisory_id="GHSA-example",
                aliases=["CVE-2099-11111"],
                queried_version="5.1.4",
            )
        ],
        lookup_status="completed",
        osv_lookup_status="completed",
    )

    recommendations = generate_follow_up_recommendations(
        [], component_research=[research]
    )

    assert len(recommendations) == 1
    item = recommendations[0]
    assert item.tool == "component-review"
    assert item.target == "component:PyPI/django@5.1.4"
    assert "GHSA-example" in item.reason
    assert "CVE-2099-11111" in item.reason
    assert "not proof" in item.reason
    assert "runtime/deployment asset" in " ".join(item.missing_data)
    assert "vendor build/revision" in " ".join(item.missing_data)
    assert item.tool_executable is False
    assert item.status == "suggested"
    assert "Do not infer host association" in item.next_action
    assert "assessed deployment" in item.objective
    assert "exposed entry point" in item.next_action
    assert "patch" not in item.objective.casefold()


def test_planner_preserves_missing_version_and_failed_osv_as_evidence_gaps() -> None:
    from vre.core.models import ComponentFingerprint, ComponentResearch

    research = ComponentResearch(
        component=ComponentFingerprint(
            name="legacy-lib",
            ecosystem="PyPI",
            source_format="spdx",
        ),
        lookup_status="not_attempted",
        osv_lookup_status="failed",
    )

    recommendations = generate_follow_up_recommendations(
        [], component_research=[research]
    )
    item = recommendations[0]

    assert "exact installed component version" in item.missing_data
    assert any("OSV package lookup (status: failed)" in gap for gap in item.missing_data)
    assert any("NVD/CPE component lookup" in gap for gap in item.missing_data)
    assert "not a negative applicability decision" in item.reason


def test_completed_empty_component_lookups_do_not_claim_no_vulnerabilities() -> None:
    from vre.core.models import ComponentFingerprint, ComponentResearch

    research = ComponentResearch(
        component=ComponentFingerprint(
            name="clean-looking-lib",
            version="1.2.3",
            purl="pkg:npm/clean-looking-lib@1.2.3",
            ecosystem="npm",
            source_format="cyclonedx",
        ),
        lookup_status="completed",
        osv_lookup_status="completed",
    )

    recommendations = generate_follow_up_recommendations(
        [], component_research=[research]
    )
    item = recommendations[0]

    assert "does not establish" in item.reason
    assert "vendor security advisory coverage for this exact component build" in item.missing_data
    assert "runtime/deployment asset" in " ".join(item.missing_data)
    assert item.priority == "medium"


def test_planner_deduplicates_same_component_identity_across_research_records() -> None:
    from vre.core.models import ComponentFingerprint, ComponentResearch

    component = ComponentFingerprint(
        name="shared-lib",
        version="2.0",
        purl="pkg:pypi/shared-lib@2.0",
        ecosystem="PyPI",
        source_format="cyclonedx",
    )
    recommendations = generate_follow_up_recommendations(
        [],
        component_research=[
            ComponentResearch(component=component),
            ComponentResearch(component=component),
        ],
    )

    assert len(recommendations) == 1

def test_open_tcp_service_does_not_hide_missing_udp_coverage() -> None:
    recommendations = generate_follow_up_recommendations(
        [ServiceFingerprint(
            host="192.0.2.150", port=443, protocol="tcp", state="open",
            service="https", product="nginx", version="1.24",
        )],
        [HostFingerprint(address="192.0.2.150", status="up")],
    )
    udp = next(
        item for item in recommendations
        if item.objective == "Establish common UDP service coverage"
    )
    assert udp.command == "nmap -sU -Pn --reason --top-ports 20 192.0.2.150"
    assert "unassessed" in udp.reason
    assert udp.tool_executable is False


def test_open_udp_service_does_not_hide_missing_tcp_coverage() -> None:
    recommendations = generate_follow_up_recommendations(
        [ServiceFingerprint(
            host="192.0.2.151", port=53, protocol="udp", state="open",
            service="domain", product="BIND", version="9",
        )],
        [HostFingerprint(address="192.0.2.151", status="up")],
    )
    tcp = next(
        item for item in recommendations
        if item.objective == "Establish common TCP service coverage"
    )
    assert tcp.command == "nmap -sT -Pn --reason --top-ports 1000 192.0.2.151"
    assert "unassessed" in tcp.reason


def test_host_without_service_fingerprints_gets_tcp_and_udp_coverage() -> None:
    recommendations = generate_follow_up_recommendations(
        [], [HostFingerprint(address="192.0.2.152", status="up")]
    )
    objectives = {item.objective for item in recommendations}
    assert "Establish common TCP service coverage" in objectives
    assert "Establish common UDP service coverage" in objectives
    assert len([
        item for item in recommendations
        if item.objective in {
            "Establish common TCP service coverage",
            "Establish common UDP service coverage",
        }
    ]) == 2
