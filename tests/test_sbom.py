import json

import pytest

from vre.core.exceptions import ScanParseError
from vre.core.models import ComponentFingerprint, ResearchReport, ScanInput
from vre.input.parser import parse_scan
from vre.input.sbom import parse_cyclonedx_json, parse_spdx_json


def test_cyclonedx_imports_root_nested_components_and_dependency_edges() -> None:
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:example",
        "metadata": {
            "component": {
                "type": "application",
                "bom-ref": "app",
                "name": "payments-api",
                "version": "2.4.0",
            }
        },
        "components": [{
            "type": "library",
            "bom-ref": "pkg:npm/lodash@4.17.20",
            "group": "lodash",
            "name": "lodash",
            "version": "4.17.20",
            "purl": "pkg:npm/lodash@4.17.20",
            "cpe": ["cpe:2.3:a:lodash:lodash:4.17.20:*:*:*:*:*:*:*"],
            "supplier": {"name": "OpenJS Foundation"},
            "scope": "required",
            "licenses": [{"license": {"id": "MIT"}}],
            "hashes": [{"alg": "SHA-256", "content": "abc123"}],
            "externalReferences": [{"type": "website", "url": "https://lodash.com"}],
            "components": [{
                "type": "library",
                "bom-ref": "pkg:npm/nested@1.2.3",
                "name": "nested",
                "version": "1.2.3",
            }],
        }],
        "dependencies": [
            {"ref": "app", "dependsOn": ["pkg:npm/lodash@4.17.20"]},
            {"ref": "pkg:npm/lodash@4.17.20", "dependsOn": ["pkg:npm/nested@1.2.3"]},
        ],
    }

    result = parse_cyclonedx_json(json.dumps(document))
    assert result.parser == "cyclonedx_json"
    assert result.sbom_document is not None
    assert result.sbom_document.serial_number == "urn:uuid:example"
    assert result.sbom_document.subject_refs == ["app"]
    assert "source_content" not in result.model_dump()
    assert [(item.name, item.version) for item in result.components] == [
        ("payments-api", "2.4.0"),
        ("lodash", "4.17.20"),
        ("nested", "1.2.3"),
    ]
    lodash = result.components[1]
    assert lodash.purl == "pkg:npm/lodash@4.17.20"
    assert lodash.cpe == ["cpe:2.3:a:lodash:lodash:4.17.20:*:*:*:*:*:*:*"]
    assert lodash.supplier == "OpenJS Foundation"
    assert lodash.licenses == ["MIT"]
    assert lodash.hashes == {"SHA-256": "abc123"}
    assert lodash.dependencies == ["pkg:npm/nested@1.2.3"]
    assert lodash.external_references == ["https://lodash.com"]


def test_spdx_imports_package_identifiers_licenses_hashes_and_relationships() -> None:
    document = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "sample-image",
        "documentNamespace": "https://example.test/spdx/unique-document",
        "creationInfo": {"created": "2026-12-06T00:00:00Z", "creators": ["Tool: test-generator"]},
        "packages": [
            {
                "name": "openssl",
                "SPDXID": "SPDXRef-openssl",
                "versionInfo": "3.0.2",
                "supplier": "Organization: OpenSSL Foundation",
                "primaryPackagePurpose": "LIBRARY",
                "licenseDeclared": "Apache-2.0",
                "licenseConcluded": "Apache-2.0",
                "checksums": [{"algorithm": "SHA256", "checksumValue": "deadbeef"}],
                "externalRefs": [
                    {
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": "pkg:generic/openssl@3.0.2",
                    },
                    {
                        "referenceCategory": "SECURITY",
                        "referenceType": "cpe23Type",
                        "referenceLocator": "cpe:2.3:a:openssl:openssl:3.0.2:*:*:*:*:*:*:*",
                    },
                ],
                "downloadLocation": "https://example.test/openssl.tar.gz",
            },
            {
                "name": "zlib",
                "SPDXID": "SPDXRef-zlib",
                "versionInfo": "1.2.13",
            },
        ],
        "relationships": [
            {
                "spdxElementId": "SPDXRef-DOCUMENT",
                "relationshipType": "DESCRIBES",
                "relatedSpdxElement": "SPDXRef-openssl",
            },
            {
                "spdxElementId": "SPDXRef-openssl",
                "relationshipType": "DEPENDS_ON",
                "relatedSpdxElement": "SPDXRef-zlib",
            }
        ],
    }

    result = parse_spdx_json(json.dumps(document))
    assert result.parser == "spdx_json"
    assert result.sbom_document is not None
    assert result.sbom_document.document_namespace == "https://example.test/spdx/unique-document"
    assert result.sbom_document.subject_refs == ["SPDXRef-openssl"]
    assert result.source_content == json.dumps(document)
    assert result.sbom_document.created == "2026-12-06T00:00:00Z"
    assert len(result.components) == 2
    openssl = result.components[0]
    assert openssl.spdx_id == "SPDXRef-openssl"
    assert openssl.version == "3.0.2"
    assert openssl.purl == "pkg:generic/openssl@3.0.2"
    assert openssl.cpe == ["cpe:2.3:a:openssl:openssl:3.0.2:*:*:*:*:*:*:*"]
    assert openssl.supplier == "OpenSSL Foundation"
    assert openssl.licenses == ["Apache-2.0"]
    assert openssl.hashes == {"SHA256": "deadbeef"}
    assert openssl.dependencies == ["SPDXRef-zlib"]
    assert openssl.external_references == ["https://example.test/openssl.tar.gz"]


@pytest.mark.parametrize(
    ("document", "expected_parser"),
    [
        ({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}, "cyclonedx_json"),
        ({"spdxVersion": "SPDX-2.3", "packages": []}, "spdx_json"),
    ],
)
def test_auto_detects_sbom_formats(document: dict[str, object], expected_parser: str) -> None:
    result = parse_scan(ScanInput(raw_text=json.dumps(document), source_name="inventory.json"))
    assert result.parser == expected_parser
    assert result.source_name == "inventory.json"
    assert result.source_sha256


def test_sbom_components_are_distinct_from_vulnerability_findings() -> None:
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [{
            "type": "library",
            "name": "example",
            "version": "1.0.0",
        }],
    }
    result = parse_scan(ScanInput(raw_text=json.dumps(document)))
    assert len(result.components) == 1
    assert result.findings == []


def test_component_inventory_survives_research_report_model_serialization() -> None:
    component = ComponentFingerprint(
        name="openssl",
        version="3.0.2",
        purl="pkg:generic/openssl@3.0.2",
        source_format="spdx",
    )
    from vre.core.models import SBOMDocumentMetadata

    document = SBOMDocumentMetadata(
        format="spdx", document_namespace="https://example.test/document",
        subject_refs=["SPDXRef-openssl"],
    )
    report = ResearchReport(
        parser="spdx_json",
        services=[],
        components=[component],
        sbom_document=document,
    )
    restored = ResearchReport.model_validate_json(report.model_dump_json())
    assert restored.components[0].purl == "pkg:generic/openssl@3.0.2"
    assert restored.sbom_document is not None
    assert restored.sbom_document.subject_refs == ["SPDXRef-openssl"]


def test_invalid_sbom_documents_are_rejected() -> None:
    with pytest.raises(ScanParseError, match="CycloneDX"):
        parse_cyclonedx_json('{"components": []}')
    with pytest.raises(ScanParseError, match="SPDX"):
        parse_spdx_json('{"packages": []}')



@pytest.mark.parametrize("input_format", ["cyclonedx_json", "spdx_json"])
def test_cli_accepts_explicit_sbom_formats(input_format: str) -> None:
    from vre.main import _build_parser

    args = _build_parser().parse_args(["analyze", "--format", input_format, "-"])
    assert args.format == input_format


def test_cli_text_report_renders_component_cve_candidates() -> None:
    from vre.core.models import (
        ComponentResearch,
        ResearchReport,
        VulnerabilityCandidate,
    )
    from vre.main import _render_text

    component = ComponentFingerprint(
        name="openssl",
        version="3.0.2",
        purl="pkg:generic/openssl@3.0.2",
        source_format="cyclonedx",
    )
    report = ResearchReport(
        parser="cyclonedx_json",
        services=[],
        components=[component],
        component_research=[
            ComponentResearch(
                component=component,
                candidates=[
                    VulnerabilityCandidate(
                        cve_id="CVE-2025-12345",
                        affected="unknown",
                        confidence="unverified",
                    )
                ],
                lookup_status="completed",
            )
        ],
    )

    rendered = _render_text(report)

    assert "[COMPONENT] openssl@3.0.2" in rendered
    assert "[CVE] CVE-2025-12345 | applicability: unknown" in rendered



def test_cli_text_report_renders_osv_advisories() -> None:
    from vre.core.models import ComponentAdvisory, ComponentResearch, ResearchReport
    from vre.main import _render_text

    component = ComponentFingerprint(
        name="requests",
        version="2.31.0",
        purl="pkg:pypi/requests@2.31.0",
        source_format="cyclonedx",
    )
    report = ResearchReport(
        parser="cyclonedx_json",
        services=[],
        components=[component],
        component_research=[
            ComponentResearch(
                component=component,
                advisories=[
                    ComponentAdvisory(
                        advisory_id="GHSA-example-1234",
                        aliases=["CVE-2025-12345"],
                        summary="Example package advisory",
                        queried_version="2.31.0",
                    )
                ],
                osv_lookup_status="completed",
            )
        ],
    )

    rendered = _render_text(report)

    assert "OSV package lookup: completed" in rendered
    assert "[OSV] GHSA-example-1234 | aliases: CVE-2025-12345" in rendered


def test_parse_scan_preserves_exact_sbom_source_text_for_evidence() -> None:
    source = '{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}\r\n'
    result = parse_scan(ScanInput(raw_text=source, format="cyclonedx_json"))
    assert result.source_content == source
    assert result.source_sha256 is not None
    assert "source_content" not in result.model_dump()


def test_cyclonedx_extracts_only_explicit_immutable_image_digest_properties() -> None:
    digest = "sha256:" + "a" * 64
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {
            "component": {
                "type": "container",
                "name": "payments-api",
                "properties": [
                    {"name": "org.opencontainers.image.digest", "value": digest},
                    {
                        "name": "oci.image.digest",
                        "value": "registry.example.test/api@sha256:" + "b" * 64,
                    },
                    {"name": "docker.image.digest", "value": "registry.example.test/api:latest"},
                ],
            }
        },
        "components": [],
    }
    result = parse_cyclonedx_json(json.dumps(document))
    assert result.sbom_document is not None
    assert result.sbom_document.image_digests == [
        digest, "registry.example.test/api@sha256:" + "b" * 64
    ]
    assert any("not immutable SHA-256" in warning for warning in result.warnings)


def test_spdx_extracts_image_digest_only_from_described_subject_package() -> None:
    digest = "registry.example.test/api@sha256:" + "c" * 64
    document = {
        "spdxVersion": "SPDX-2.3",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "api-image",
        "packages": [
            {
                "name": "api-image",
                "SPDXID": "SPDXRef-IMAGE",
                "externalRefs": [{
                    "referenceCategory": "OTHER",
                    "referenceType": "oci-image-digest",
                    "referenceLocator": digest,
                }],
            },
            {
                "name": "unrelated",
                "SPDXID": "SPDXRef-OTHER",
                "externalRefs": [{
                    "referenceCategory": "OTHER",
                    "referenceType": "oci-image-digest",
                    "referenceLocator": "registry.example.test/other@sha256:" + "d" * 64,
                }],
            },
        ],
        "relationships": [{
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relationshipType": "DESCRIBES",
            "relatedSpdxElement": "SPDXRef-IMAGE",
        }],
    }
    result = parse_spdx_json(json.dumps(document))
    assert result.sbom_document is not None
    assert result.sbom_document.image_digests == [digest]



def test_cyclonedx_imports_explicit_rpm_source_distribution_purl() -> None:
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [{
            "type": "library",
            "name": "openssl-libs",
            "version": "3.0.7-18.el9_2",
            "purl": (
                "pkg:rpm/redhat/openssl-libs@3.0.7-18.el9_2"
                "?arch=aarch64&distro=rhel-9"
            ),
            "externalReferences": [{
                "type": "source-distribution",
                "url": (
                    "pkg:rpm/redhat/openssl@3.0.7-18.el9_2"
                    "?arch=src&epoch=1&distro=rhel-9"
                ),
            }],
        }],
    }

    result = parse_cyclonedx_json(json.dumps(document))

    assert result.components[0].source_purls == [
        "pkg:rpm/redhat/openssl@3.0.7-18.el9_2?arch=src&epoch=1&distro=rhel-9"
    ]


@pytest.mark.parametrize(
    "source_reference",
    [
        "https://example.test/openssl.src.rpm",
        "pkg:rpm/rocky-linux/openssl@3.0.7-18.el9?arch=src&distro=rocky-9",
        "pkg:rpm/redhat/openssl@3.0.7-18.el9_2?arch=src&distro=rhel-8",
        "pkg:rpm/redhat/openssl@3.0.7-18.el9_2?arch=src",
        "pkg:rpm/redhat/openssl@3.0.7-18.el9_2?arch=x86_64&distro=rhel-9",
        "pkg:rpm/redhat/openssl@3.0.7-18.el9_2?arch=src&arch=nosrc&distro=rhel-9",
        "pkg:rpm/redhat/openssl@3.0.7-18.el9_2?arch=src&distro=rhel-9&distro=rhel-8",
        "pkg:rpm/redhat/openssl?arch=src&distro=rhel-9",
    ],
)
def test_cyclonedx_rejects_unbound_or_non_source_rpm_references(
    source_reference: str,
) -> None:
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [{
            "type": "library",
            "name": "openssl-libs",
            "version": "3.0.7-18.el9_2",
            "purl": (
                "pkg:rpm/redhat/openssl-libs@3.0.7-18.el9_2"
                "?arch=aarch64&distro=rhel-9"
            ),
            "externalReferences": [{
                "type": "source-distribution",
                "url": source_reference,
            }],
        }],
    }

    result = parse_cyclonedx_json(json.dumps(document))

    assert result.components[0].source_purls == []


def test_spdx_generated_from_relationship_resolves_rpm_source_package() -> None:
    document = {
        "spdxVersion": "SPDX-2.3",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "rpm-image",
        "packages": [
            {
                "name": "openssl-libs",
                "SPDXID": "SPDXRef-openssl-libs",
                "versionInfo": "3.0.7-18.el9_2",
                "externalRefs": [{
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": (
                        "pkg:rpm/redhat/openssl-libs@3.0.7-18.el9_2"
                        "?arch=aarch64&distro=rhel-9"
                    ),
                }],
            },
            {
                "name": "openssl",
                "SPDXID": "SPDXRef-openssl-srpm",
                "versionInfo": "3.0.7-18.el9_2",
                "externalRefs": [{
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": (
                        "pkg:rpm/redhat/openssl@3.0.7-18.el9_2"
                        "?arch=src&epoch=1&distro=rhel-9"
                    ),
                }],
            },
        ],
        "relationships": [{
            "spdxElementId": "SPDXRef-openssl-libs",
            "relationshipType": "GENERATED_FROM",
            "relatedSpdxElement": "SPDXRef-openssl-srpm",
        }],
    }

    result = parse_spdx_json(json.dumps(document))
    binary = next(item for item in result.components if item.spdx_id == "SPDXRef-openssl-libs")

    assert binary.source_component_refs == ["SPDXRef-openssl-srpm"]
    assert binary.source_purls == [
        "pkg:rpm/redhat/openssl@3.0.7-18.el9_2?arch=src&epoch=1&distro=rhel-9"
    ]


def test_spdx_generated_from_requires_matching_rpm_source_identity() -> None:
    document = {
        "spdxVersion": "SPDX-2.3",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "rpm-image",
        "packages": [
            {
                "name": "openssl-libs",
                "SPDXID": "SPDXRef-binary",
                "versionInfo": "3.0.7-18.el9_2",
                "externalRefs": [{
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": (
                        "pkg:rpm/redhat/openssl-libs@3.0.7-18.el9_2?arch=aarch64"
                    ),
                }],
            },
            {
                "name": "openssl",
                "SPDXID": "SPDXRef-source",
                "versionInfo": "3.0.7-18.el9_2",
                "externalRefs": [{
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": "pkg:rpm/rocky-linux/openssl@3.0.7-18.el9?arch=src",
                }],
            },
        ],
        "relationships": [{
            "spdxElementId": "SPDXRef-binary",
            "relationshipType": "GENERATED_FROM",
            "relatedSpdxElement": "SPDXRef-source",
        }],
    }

    result = parse_spdx_json(json.dumps(document))
    binary = next(item for item in result.components if item.spdx_id == "SPDXRef-binary")

    assert binary.source_component_refs == ["SPDXRef-source"]
    assert binary.source_purls == []


def test_cyclonedx_15_does_not_treat_source_distribution_as_standardized() -> None:
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [{
            "type": "library",
            "name": "openssl-libs",
            "version": "3.0.7-18.el9_2",
            "purl": "pkg:rpm/redhat/openssl-libs@3.0.7-18.el9_2?arch=aarch64",
            "externalReferences": [{
                "type": "source-distribution",
                "url": "pkg:rpm/redhat/openssl@3.0.7-18.el9_2?arch=src",
            }],
        }],
    }

    result = parse_cyclonedx_json(json.dumps(document))

    assert result.components[0].source_purls == []
