from __future__ import annotations

import pytest

from vre.core.models import Finding
from vre.cwe_intelligence import infer_cwe_hypotheses
from vre.input.source_analysis import analyze_python_source


def _infer(title: str, description: str = "", source: str = "scanner_json"):
    return infer_cwe_hypotheses(
        [
            Finding(
                source=source,
                finding_id="finding-000000000001",
                title=title,
                description=description,
                host="192.0.2.10",
            )
        ]
    )


def test_kubernetes_overprivileged_rbac_produces_low_confidence_cwe_269() -> None:
    hypotheses = _infer(
        "Kubernetes ClusterRoleBinding grants cluster-admin",
        "The binding attaches a broad role to a workload service account.",
        source="kubernetes_json",
    )

    assert [item.cwe_id for item in hypotheses] == ["CWE-269"]
    hypothesis = hypotheses[0]
    assert hypothesis.confidence == "low"
    assert "effective principal" in " ".join(hypothesis.missing_evidence)
    assert "source=kubernetes_json" in hypothesis.evidence_provenance[0]
    assert "finding-000000000001" in hypothesis.evidence_provenance[0]


def test_cloud_public_write_permission_produces_low_confidence_cwe_732() -> None:
    hypotheses = _infer(
        "Cloud storage bucket has anonymous write access",
        "Public write access to the bucket is enabled by its effective policy.",
        source="cloud_inventory",
    )

    assert [item.cwe_id for item in hypotheses] == ["CWE-732"]
    assert hypotheses[0].confidence == "low"
    assert "effective anonymous/public permissions" in " ".join(
        hypotheses[0].missing_evidence
    )


def test_generic_kubernetes_or_public_bucket_wording_does_not_infer_cwe() -> None:
    hypotheses = _infer(
        "Kubernetes ClusterRole exists",
        "The cloud bucket is public.",
        source="inventory",
    )

    assert hypotheses == []


def test_network_transport_weaknesses_require_specific_scanner_evidence() -> None:
    certificate = _infer(
        "TLS certificate verification disabled",
        "Hostname verification is disabled for the outbound API client.",
        source="network_scanner",
    )
    cleartext = _infer(
        "Credentials transmitted in cleartext",
        "Password transmitted over HTTP on the test endpoint.",
        source="web_scanner",
    )

    assert [item.cwe_id for item in certificate] == ["CWE-295"]
    assert [item.cwe_id for item in cleartext] == ["CWE-319"]
    assert all(item.confidence == "low" for item in certificate + cleartext)


def test_identity_and_mobile_weaknesses_keep_distinct_cwe_mappings() -> None:
    password_policy = _infer(
        "Weak password policy",
        "Password complexity is not enforced by the identity realm.",
        source="identity_scanner",
    )
    android = _infer(
        "Exported Android activity without permission",
        "The merged manifest declares android:exported=true.",
        source="mobile_scanner",
    )
    deep_link = _infer(
        "Deep link handler bypasses authorization",
        "The custom URL scheme invokes a protected action without authorization.",
        source="mobile_scanner",
    )

    assert [item.cwe_id for item in password_policy] == ["CWE-521"]
    assert [item.cwe_id for item in android] == ["CWE-926"]
    assert [item.cwe_id for item in deep_link] == ["CWE-939"]
    assert all(
        item.confidence == "low"
        for group in (password_policy, android, deep_link)
        for item in group
    )


def test_generic_tls_android_and_password_mentions_do_not_create_cwe_hypotheses() -> None:
    hypotheses = _infer(
        "TLS enabled; Android application detected",
        "The application has a password field and a deep link.",
        source="inventory",
    )

    assert hypotheses == []


def test_new_explicit_cwe_ids_have_reviewed_mapping_and_validation_guidance() -> None:
    from vre.cwe_intelligence import references_for_cwe_ids, validation_guidance_for_cwe_ids

    identifiers = ["CWE-295", "CWE-319", "CWE-521", "CWE-926", "CWE-939"]
    assert references_for_cwe_ids(identifiers) == ["aptt.cwe.selection-mapping"]
    guidance = validation_guidance_for_cwe_ids(identifiers)
    assert len(guidance) == len(identifiers)
    assert all(len(item) > 40 for item in guidance)

def test_cwe_template_profiles_cover_curated_and_unlisted_identifiers() -> None:
    from vre.cwe_intelligence import cwe_template_profiles

    profiles = cwe_template_profiles(["CWE-79", "CWE-639", "CWE-99999", "invalid"])
    assert [item["cwe_id"] for item in profiles] == [
        "CWE-79", "CWE-639", "CWE-99999"
    ]
    assert profiles[0]["label"] == "Cross-site scripting"
    assert profiles[0]["catalog_status"] == "curated"
    assert profiles[1]["knowledge_base_ref"] == "aptt.vuln.idor-bola"
    assert profiles[2]["catalog_status"] == "generic"
    assert profiles[2]["template_id"] == "cwe_99999"
    assert profiles[2]["required_evidence"]


def test_ad_windows_and_firmware_indicators_map_to_specific_cwes() -> None:
    delegation = _infer(
        "Active Directory unconstrained Kerberos delegation",
        "The service account is configured for unconstrained delegation.",
        source="active_directory",
    )
    service_path = _infer(
        "Unquoted Windows service path",
        "The service executable path contains spaces and is unquoted.",
        source="windows_audit",
    )
    firmware = _infer(
        "Default credentials for the router firmware",
        "The management interface retains vendor default credentials.",
        source="firmware_audit",
    )

    assert [item.cwe_id for item in delegation] == ["CWE-269"]
    assert [item.cwe_id for item in service_path] == ["CWE-428"]
    assert [item.cwe_id for item in firmware] == ["CWE-798"]
    assert all(
        item.confidence == "low"
        for group in (delegation, service_path, firmware)
        for item in group
    )


def test_ad_group_membership_or_unquoted_path_without_explicit_weakness_is_not_enough() -> None:
    hypotheses = _infer(
        "Domain Admins group and Windows service discovered",
        "A service executable path is configured in the registry.",
        source="inventory",
    )

    assert hypotheses == []


def test_source_code_deserialization_indicator_requires_untrusted_input_context() -> None:
    hypothesis = _infer(
        "Unsafe deserialization of untrusted data",
        "The application passes attacker-controlled bytes to pickle.loads.",
        source="sast_json",
    )
    generic = _infer(
        "Serialization library detected",
        "The project uses JSON serialization for internal data.",
        source="dependency_inventory",
    )

    assert [item.cwe_id for item in hypothesis] == ["CWE-502"]
    assert hypothesis[0].confidence == "low"
    assert "deserialization" in " ".join(hypothesis[0].missing_evidence)
    assert generic == []


def test_wireless_and_crypto_scans_map_only_explicit_weak_algorithm_evidence() -> None:
    wireless = _infer(
        "WEP encryption enabled on wireless access point",
        "The WLAN advertises WEP as an enabled security mode.",
        source="wireless_audit",
    )
    bluetooth = _infer(
        "Bluetooth uses legacy pairing encryption",
        source="bluetooth_audit",
    )
    key_size = _infer(
        "RSA key length is below 2048 bits",
        "The TLS endpoint presents a 1024-bit RSA key.",
        source="tls_audit",
    )
    generic = _infer(
        "Wireless access point discovered",
        "The device supports WPA2 and Bluetooth.",
        source="inventory",
    )

    assert [item.cwe_id for item in wireless] == ["CWE-327"]
    assert [item.cwe_id for item in bluetooth] == ["CWE-327"]
    assert [item.cwe_id for item in key_size] == ["CWE-326"]
    assert generic == []


def test_cwe_hypothesis_domain_is_bound_to_its_matching_finding() -> None:
    from vre.cwe_intelligence import infer_cwe_hypotheses

    hypotheses = infer_cwe_hypotheses([
        Finding(
            source="bluetooth_audit",
            finding_id="bt-domain-0001",
            title="Bluetooth uses legacy pairing encryption",
            host="192.0.2.130",
        ),
        Finding(
            source="tls_audit",
            finding_id="tls-domain-0001",
            title="TLS certificate verification disabled",
            host="192.0.2.131",
        ),
    ])
    by_cwe = {item.cwe_id: item for item in hypotheses}

    assert by_cwe["CWE-327"].domain == "wireless"
    assert by_cwe["CWE-295"].domain == "network"


def test_network_appliance_domain_is_classified_from_source() -> None:
    from vre.cwe_intelligence import classify_cwe_domain

    assert classify_cwe_domain("CWE-798", "router_audit") == "network_appliance"
    assert classify_cwe_domain("CWE-798", "firewall_inventory") == "network_appliance"


def test_cwe_hypothesis_uses_general_domain_for_cross_domain_evidence() -> None:
    hypotheses = infer_cwe_hypotheses([
        Finding(
            source="router_audit",
            finding_id="router-credential-0001",
            title="Default credentials for the router",
            host="192.0.2.140",
        ),
        Finding(
            source="firmware_audit",
            finding_id="firmware-credential-0001",
            title="Default credentials for the router firmware",
            host="192.0.2.141",
        ),
    ])

    hypothesis = next(item for item in hypotheses if item.cwe_id == "CWE-798")
    assert hypothesis.domain == "general"
    assert "indicator may be informational" in " ".join(
        hypothesis.alternative_explanations
    )
    assert len(hypothesis.evidence_provenance) == 2

    reversed_hypotheses = infer_cwe_hypotheses([
        Finding(
            source="firmware_audit",
            finding_id="firmware-credential-0001",
            title="Default credentials for the router firmware",
            host="192.0.2.141",
        ),
        Finding(
            source="router_audit",
            finding_id="router-credential-0001",
            title="Default credentials for the router",
            host="192.0.2.140",
        ),
    ])
    reversed_hypothesis = next(
        item for item in reversed_hypotheses if item.cwe_id == "CWE-798"
    )
    assert reversed_hypothesis.domain == hypothesis.domain
    assert reversed_hypothesis.evidence_provenance == hypothesis.evidence_provenance


def test_cwe_hypothesis_retains_specific_domain_for_same_domain_evidence() -> None:
    hypotheses = infer_cwe_hypotheses([
        Finding(
            source="router_audit",
            finding_id="router-credential-0002",
            title="Default credentials for the router",
            host="192.0.2.142",
        ),
        Finding(
            source="firewall_audit",
            finding_id="firewall-credential-0002",
            title="Default credentials for the firewall",
            host="192.0.2.143",
        ),
    ])

    hypothesis = next(item for item in hypotheses if item.cwe_id == "CWE-798")
    assert hypothesis.domain == "network_appliance"
    assert "management plane" in " ".join(hypothesis.alternative_explanations)

def test_cwe_provenance_distinguishes_findings_without_ids_without_storing_text() -> None:
    findings = [
        Finding(
            source="web_scanner",
            title="Hard-coded credentials found in configuration",
            description="Credential marker in config alpha.",
            host="192.0.2.150",
            port=443,
            matched_at="https://example.test/config",
        ),
        Finding(
            source="web_scanner",
            title="Hard-coded credentials found in deployment manifest",
            description="Credential marker in manifest beta.",
            host="192.0.2.150",
            port=443,
            matched_at="https://example.test/config",
        ),
    ]

    hypothesis = next(
        item for item in infer_cwe_hypotheses(findings)
        if item.cwe_id == "CWE-798"
    )

    assert len(hypothesis.evidence_provenance) == 2
    assert all("finding_fingerprint=" in item for item in hypothesis.evidence_provenance)
    assert all("Credential marker" not in item for item in hypothesis.evidence_provenance)
    assert hypothesis.evidence_provenance == tuple(sorted(hypothesis.evidence_provenance))

    reversed_hypothesis = next(
        item for item in infer_cwe_hypotheses(list(reversed(findings)))
        if item.cwe_id == "CWE-798"
    )
    assert reversed_hypothesis.evidence_provenance == hypothesis.evidence_provenance


def test_cwe_cross_source_correlation_requires_same_asset_and_independent_sources() -> None:
    from vre.cwe_intelligence import correlate_cwe_evidence

    findings = [
        Finding(
            source="nuclei_json",
            finding_id="nuclei-1",
            title="SQL injection detected",
            host="API.EXAMPLE.TEST",
            port=443,
            matched_at="https://api.example.test:443/v1/items",
        ),
        Finding(
            source="burp_xml",
            finding_id="burp-1",
            title="SQL injection in parameter",
            host="api.example.test",
            port=443,
            matched_at="https://api.example.test/v1/items",
        ),
        Finding(
            source="nuclei_json",
            finding_id="nuclei-2",
            title="SQL injection detected",
            host="other.example.test",
            port=443,
            matched_at="https://other.example.test/v1/items",
        ),
    ]

    correlations = correlate_cwe_evidence(findings)
    matching = next(
        item for item in correlations
        if item.asset_key == "api.example.test:443/v1/items"
    )
    separate = next(
        item for item in correlations
        if item.asset_key == "other.example.test:443/v1/items"
    )

    assert matching.cwe_id == "CWE-89"
    assert matching.finding_ids == ("burp-1", "nuclei-1")
    assert matching.sources == ("burp", "nuclei")
    assert matching.independent_source_count == 2
    assert matching.independently_corroborated is True
    assert separate.independently_corroborated is False


def test_cwe_correlation_does_not_count_parser_aliases_as_independent_sources() -> None:
    from vre.cwe_intelligence import correlate_cwe_evidence

    correlations = correlate_cwe_evidence([
        Finding(
            source="nmap_xml",
            finding_id="nmap-xml-1",
            title="TLS certificate verification disabled",
            host="192.0.2.150",
            port=443,
        ),
        Finding(
            source="nmap_json",
            finding_id="nmap-json-1",
            title="TLS certificate verification disabled",
            host="192.0.2.150",
            port=443,
        ),
    ])

    assert len(correlations) == 1
    assert correlations[0].sources == ("nmap",)
    assert correlations[0].independent_source_count == 1
    assert correlations[0].independently_corroborated is False


def test_cwe_correlation_ignores_findings_without_canonical_asset_identity() -> None:
    from vre.cwe_intelligence import correlate_cwe_evidence

    assert correlate_cwe_evidence([
        Finding(
            source="burp_xml",
            finding_id="hostless-1",
            title="SQL injection detected",
        )
    ]) == []

def test_cwe_correlation_collapses_aliases_but_keeps_independent_tools() -> None:
    from vre.cwe_intelligence import correlate_cwe_evidence

    correlations = correlate_cwe_evidence([
        Finding(
            source="httpx_json",
            finding_id="httpx-json-1",
            title="SQL injection detected",
            host="api.example.test",
            port=443,
        ),
        Finding(
            source="httpx_ndjson",
            finding_id="httpx-ndjson-1",
            title="SQL injection detected",
            host="api.example.test",
            port=443,
        ),
        Finding(
            source="masscan_json",
            finding_id="masscan-1",
            title="SQL injection detected",
            host="api.example.test",
            port=443,
        ),
    ])

    assert len(correlations) == 1
    assert correlations[0].sources == ("httpx", "masscan")
    assert correlations[0].independent_source_count == 2
    assert correlations[0].independently_corroborated is True

def test_cloud_read_access_database_and_container_privilege_indicators() -> None:
    public_read = _infer(
        "Cloud storage bucket is publicly readable",
        "Anonymous read access to the bucket is allowed by the effective policy.",
        source="cloud_inventory",
    )
    database_credentials = _infer(
        "Default credentials for PostgreSQL database",
        "The database service accepts its vendor-provided default credentials.",
        source="database_audit",
    )
    database_transport = _infer(
        "Database connection without TLS",
        "Database traffic is transmitted without encryption.",
        source="database_scanner",
    )
    container_privileges = _infer(
        "Privileged container enabled",
        "The workload runs as root and has CAP_SYS_ADMIN.",
        source="kubernetes_audit",
    )

    assert [item.cwe_id for item in public_read] == ["CWE-732"]
    assert public_read[0].domain == "cloud"
    assert [item.cwe_id for item in database_credentials] == ["CWE-798"]
    assert database_credentials[0].domain == "database"
    assert [item.cwe_id for item in database_transport] == ["CWE-319"]
    assert database_transport[0].domain == "database"
    assert [item.cwe_id for item in container_privileges] == ["CWE-250"]
    assert container_privileges[0].domain == "containers"
    assert all(
        item.confidence == "low"
        for group in (
            public_read, database_credentials, database_transport, container_privileges
        )
        for item in group
    )


def test_generic_inventory_does_not_create_domain_cwe_hypotheses() -> None:
    assert _infer(
        "Public cloud storage bucket",
        "PostgreSQL database and Kubernetes container were discovered.",
        source="inventory",
    ) == []




def test_drf_source_review_finding_flows_into_low_confidence_cwe_639() -> None:
    findings = analyze_python_source(
        "from django.urls import path\n"
        "from rest_framework.viewsets import GenericViewSet\n"
        "class InvoiceViewSet(GenericViewSet):\n"
        "    def retrieve(self, request, pk=None):\n"
        "        return self.get_object()\n"
        "urlpatterns = [path('invoices/<int:pk>/', InvoiceViewSet.as_view())]\n",
        "views.py",
    )
    review = next(
        item for item in findings
        if item.title == "DRF object-access ownership review required"
    )

    hypotheses = infer_cwe_hypotheses([review])

    assert [item.cwe_id for item in hypotheses] == ["CWE-639"]
    assert hypotheses[0].confidence == "low"
    assert "two principals with distinct object ownership" in (
        hypotheses[0].missing_evidence
    )
    assert any("drf_method=retrieve" in item for item in hypotheses[0].evidence_provenance)



@pytest.mark.parametrize(
    ("source", "raw", "expected_cwe", "expected_domain"),
    [
        (
            "network_scanner",
            {"tls": {"certificateValidationEnabled": False}},
            "CWE-295",
            "network",
        ),
        (
            "database_inventory",
            {"database_tls_enabled": False},
            "CWE-319",
            "database",
        ),
        (
            "wireless_audit",
            {"wifi_security": "WEP"},
            "CWE-327",
            "wireless",
        ),
        (
            "kubernetes_inventory",
            {"spec": {"containers": [{"securityContext": {"privileged": True}}]}},
            "CWE-250",
            "containers",
        ),
        (
            "cloud_inventory",
            {"bucket": {"publicAccess": True}},
            "CWE-732",
            "cloud",
        ),
        (
            "firmware_audit",
            {"device": {"default_credentials": True}},
            "CWE-798",
            "iot_firmware",
        ),
        (
            "mobile_manifest",
            {"manifest": {"android_exported": True}},
            "CWE-926",
            "mobile",
        ),
        (
            "network_appliance_audit",
            {"management_authentication_required": False},
            "CWE-306",
            "network_appliance",
        ),
    ],
)
def test_structured_scanner_metadata_produces_bounded_domain_cwe_hypotheses(
    source: str,
    raw: dict[str, object],
    expected_cwe: str,
    expected_domain: str,
) -> None:
    hypothesis, = infer_cwe_hypotheses([
        Finding(
            source=source,
            finding_id="finding-structured-000001",
            title="Configuration metadata imported",
            description="Normalized structured configuration evidence.",
            host="192.0.2.55",
            raw=raw,
        )
    ])

    assert hypothesis.cwe_id == expected_cwe
    assert hypothesis.domain == expected_domain
    assert hypothesis.confidence == "low"
    assert hypothesis.evidence_provenance
    assert "matched_field=raw." in hypothesis.evidence_provenance[0]
    assert "True" not in hypothesis.evidence_provenance[0]
    assert "False" not in hypothesis.evidence_provenance[0]
    assert hypothesis.alternative_explanations
    assert hypothesis.preconditions


@pytest.mark.parametrize(
    ("source", "raw"),
    [
        ("database_inventory", {"database_tls_enabled": True}),
        ("cloud_inventory", {"public_access": False}),
        ("wireless_audit", {"wifi_security": "WPA3"}),
        ("kubernetes_inventory", {"container_privileged": False}),
        ("firmware_audit", {"default_credentials": False}),
        ("mobile_manifest", {"android_exported": False}),
        ("network_appliance_audit", {"management_authentication_required": True}),
        ("inventory", {"description": "public access and default credentials"}),
    ],
)
def test_structured_cwe_rules_reject_safe_or_ambiguous_metadata(
    source: str, raw: dict[str, object]
) -> None:
    hypotheses = infer_cwe_hypotheses([
        Finding(
            source=source,
            finding_id="finding-structured-negative",
            title="Inventory metadata",
            raw=raw,
        )
    ])

    assert hypotheses == []


def test_structured_cwe_metadata_is_depth_and_size_bounded() -> None:
    from vre.cwe_intelligence import _structured_evidence_fields

    raw: dict[str, object] = {
        "metadata": {
            "deep": {
                "deeper": {
                    "deepest": {
                        "extra": {
                            "tls": {
                                "database_tls_enabled": False,
                            }
                        }
                    }
                }
            }
        },
        "database_tls_enabled": False,
    }
    extracted = _structured_evidence_fields(raw)

    assert len(extracted) == 1
    assert "database_tls_enabled" in next(iter(extracted))
    assert "false" in next(iter(extracted.values()))



@pytest.mark.parametrize(
    ("metadata_key", "metadata_value", "expected_cwe", "expected_domain"),
    [
        ("iam_wildcard_permissions", True, "CWE-269", "identity_ad"),
        ("unquoted_service_path", True, "CWE-428", "linux_windows"),
        ("weak_password_policy", True, "CWE-521", "identity_ad"),
        ("untrusted_deserialization", True, "CWE-502", "source_code"),
        ("untrusted_input_in_sql_query", True, "CWE-89", "web_api"),
        ("object_level_authorization_enforced", False, "CWE-639", "web_api"),
        ("protected_resource_authorization_required", False, "CWE-862", "web_api"),
        ("weak_key_length", True, "CWE-326", "network"),
    ],
)
def test_generic_scanner_structured_metadata_maps_to_specific_cwe_domain(
    metadata_key: str,
    metadata_value: bool,
    expected_cwe: str,
    expected_domain: str,
) -> None:
    hypotheses = infer_cwe_hypotheses([
        Finding(
            source="nuclei",
            finding_id="generic-scanner-structured-0001",
            title="Structured scanner metadata",
            raw={metadata_key: metadata_value},
        )
    ])

    hypothesis, = hypotheses
    assert hypothesis.cwe_id == expected_cwe
    assert hypothesis.domain == expected_domain
    assert hypothesis.confidence == "low"
    assert any(
        f"matched_field=raw.{metadata_key}" in item
        for item in hypothesis.evidence_provenance
    )



def test_structured_metadata_filter_never_retains_credential_values() -> None:
    from vre.core.structured_evidence import extract_structured_security_metadata

    filtered = extract_structured_security_metadata({
        "default_credentials": "admin:super-secret",
        "public_access": "public-read",
        "wifi_security": "wep",
        "password": "unrelated-secret",
        "nested": {
            "uses_default_credentials": "operator:secret",
            "management_authentication_required": "false",
        },
    })

    assert filtered == {
        "public_access": "public-read",
        "wifi_security": "wep",
        "nested": {"management_authentication_required": "false"},
    }
    assert "super-secret" not in str(filtered)
    assert "operator:secret" not in str(filtered)
    assert "unrelated-secret" not in str(filtered)
