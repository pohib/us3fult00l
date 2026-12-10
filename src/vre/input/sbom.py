"""CycloneDX and SPDX SBOM importers.

These adapters normalize component inventory only. They do not infer vulnerabilities;
CVE applicability is evaluated later from component identifiers and version evidence.
"""

import json
import re
from typing import Any
from urllib.parse import parse_qsl

from vre.core.exceptions import ScanParseError
from vre.core.models import ComponentFingerprint, ParseResult, SBOMDocumentMetadata
from vre.input.oci import parse_oci_image_reference

_MAX_COMPONENTS = 10_000
_MAX_NESTING = 20
_MAX_TEXT = 4_096


def _text(value: Any) -> str | None:
    if isinstance(value, str):
        cleaned = value.strip()
        return cleaned[:_MAX_TEXT] if cleaned else None
    return None


def _strings(value: Any, *, limit: int = 100) -> list[str]:
    if isinstance(value, str):
        return [value[:_MAX_TEXT]] if value.strip() else []
    if not isinstance(value, list):
        return []
    return list(dict.fromkeys(
        item[:_MAX_TEXT] for item in value
        if isinstance(item, str) and item.strip()
    ))[:limit]



_IMAGE_DIGEST_PROPERTIES = {
    "org.opencontainers.image.digest",
    "oci.image.digest",
    "docker.image.digest",
    "container.image.digest",
    "image.digest",
}
_SHA256_DIGEST = re.compile(r"^sha256:([a-fA-F0-9]{64})$")


def _image_digest(value: Any) -> str | None:
    candidate = _text(value)
    if candidate is None:
        return None
    match = _SHA256_DIGEST.fullmatch(candidate)
    if match is not None:
        return "sha256:" + match.group(1).lower()
    try:
        reference = parse_oci_image_reference(candidate, require_digest=True)
    except ScanParseError:
        return None
    if reference.tag is not None:
        return None
    return reference.canonical_digest_reference


def _cyclonedx_image_digests(
    metadata: dict[str, Any], root_component: dict[str, Any] | None, warnings: list[str]
) -> list[str]:
    digests: list[str] = []
    sources = [metadata.get("properties")]
    if root_component is not None:
        sources.append(root_component.get("properties"))
    for source in sources:
        if not isinstance(source, list):
            continue
        for item in source[:256]:
            if not isinstance(item, dict):
                continue
            name = (_text(item.get("name")) or "").lower()
            if name not in _IMAGE_DIGEST_PROPERTIES:
                continue
            digest = _image_digest(item.get("value"))
            if digest is None:
                warnings.append(
                    f"CycloneDX image digest property {name!r} is not immutable SHA-256."
                )
                continue
            if digest not in digests:
                digests.append(digest)
    return digests


def _spdx_image_digests(
    packages: list[Any], subject_refs: list[str], warnings: list[str]
) -> list[str]:
    subjects = set(subject_refs)
    digests: list[str] = []
    for package in packages[:_MAX_COMPONENTS]:
        if not isinstance(package, dict) or _text(package.get("SPDXID")) not in subjects:
            continue
        refs = package.get("externalRefs")
        if not isinstance(refs, list):
            continue
        for item in refs[:256]:
            if not isinstance(item, dict):
                continue
            reference_type = (_text(item.get("referenceType")) or "").lower()
            if reference_type not in {
                "oci-image-digest", "image-digest", "container-image-digest"
            }:
                continue
            digest = _image_digest(item.get("referenceLocator"))
            if digest is None:
                warnings.append("SPDX subject package declares a non-immutable image digest.")
                continue
            if digest not in digests:
                digests.append(digest)
    return digests


def _purl_ecosystem(value: str | None) -> str | None:
    if not value or not value.startswith("pkg:"):
        return None
    return value[4:].split("/", 1)[0].split("@", 1)[0] or None


def _supplier(value: Any) -> str | None:
    if isinstance(value, dict):
        return _text(value.get("name"))
    return _text(value)


def _cyclonedx_licenses(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    licenses: list[str] = []
    for entry in value[:100]:
        if not isinstance(entry, dict):
            continue
        license_data = entry.get("license")
        if isinstance(license_data, dict):
            identifier = _text(license_data.get("id"))
            name = _text(license_data.get("name"))
            expression = _text(license_data.get("expression"))
            selected = identifier or expression or name
            if selected:
                licenses.append(selected)
        elif isinstance(entry.get("expression"), str):
            licenses.append(entry["expression"][:_MAX_TEXT])
    return list(dict.fromkeys(licenses))


def _cyclonedx_hashes(value: Any) -> dict[str, str]:
    if not isinstance(value, list):
        return {}
    hashes: dict[str, str] = {}
    for item in value[:100]:
        if not isinstance(item, dict):
            continue
        algorithm = _text(item.get("alg"))
        digest = _text(item.get("content"))
        if algorithm and digest:
            hashes[algorithm] = digest[:512]
    return hashes


def _rpm_source_purl(value: Any, binary_purl: str | None) -> str | None:
    """Accept only an explicit RPM source PURL matching the binary vendor namespace."""
    candidate = _text(value)
    if candidate is None or not candidate.startswith("pkg:rpm/"):
        return None
    if not isinstance(binary_purl, str) or not binary_purl.startswith("pkg:rpm/"):
        return None

    def parts(purl: str) -> tuple[str, str, dict[str, str], bool]:
        path, separator, query = purl[4:].partition("?")
        package_path = path.split("#", 1)[0]
        path_parts = package_path.split("/")
        if len(path_parts) != 3 or path_parts[0].casefold() != "rpm":
            return "", "", {}, False
        namespace, package_name = path_parts[1], path_parts[2]
        version_separator = "@" in package_name
        package_name, version = (
            package_name.rsplit("@", 1) if version_separator else (package_name, "")
        )
        qualifier_pairs = (
            parse_qsl(query.split("#", 1)[0], keep_blank_values=True)
            if separator else []
        )
        if len({key.casefold() for key, _ in qualifier_pairs}) != len(qualifier_pairs):
            return "", "", {}, False
        qualifiers = {key.casefold(): item for key, item in qualifier_pairs}
        versioned = version_separator and bool(version)
        return namespace.casefold(), package_name, qualifiers, versioned

    source_namespace, source_name, source_qualifiers, source_versioned = parts(candidate)
    binary_namespace, _, binary_qualifiers, _ = parts(binary_purl)
    if (
        not source_namespace
        or source_namespace != binary_namespace
        or not source_name
        or not source_versioned
        or source_qualifiers.get("arch", "").casefold() not in {"src", "nosrc"}
    ):
        return None
    binary_distro = binary_qualifiers.get("distro")
    source_distro = source_qualifiers.get("distro")
    if bool(binary_distro) != bool(source_distro):
        return None
    if binary_distro and source_distro and binary_distro.casefold() != source_distro.casefold():
        return None
    return candidate


def _cyclonedx_rpm_source_purls(value: Any, binary_purl: str | None) -> list[str]:
    references = value.get("externalReferences") if isinstance(value, dict) else None
    if not isinstance(references, list):
        return []
    result: list[str] = []
    for reference in references[:100]:
        if not isinstance(reference, dict):
            continue
        if _text(reference.get("type")) != "source-distribution":
            continue
        source_purl = _rpm_source_purl(reference.get("url"), binary_purl)
        if source_purl and source_purl not in result:
            result.append(source_purl)
    return result


def _cyclonedx_component(
    value: Any,
    *,
    dependencies: dict[str, list[str]],
    allow_source_distribution: bool,
) -> ComponentFingerprint | None:
    if not isinstance(value, dict):
        return None
    name = _text(value.get("name"))
    if not name:
        return None
    bom_ref = _text(value.get("bom-ref"))
    return ComponentFingerprint(
        bom_ref=bom_ref,
        name=name,
        version=_text(value.get("version")),
        purl=_text(value.get("purl")),
        cpe=_strings(value.get("cpe")),
        supplier=_supplier(value.get("supplier")),
        group=_text(value.get("group")),
        ecosystem=_purl_ecosystem(_text(value.get("purl"))),
        scope=_text(value.get("scope")),
        licenses=_cyclonedx_licenses(value.get("licenses")),
        hashes=_cyclonedx_hashes(value.get("hashes")),
        external_references=[
            item["url"][:_MAX_TEXT]
            for item in (value.get("externalReferences") or [])[:100]
            if isinstance(item, dict)
            and isinstance(item.get("url"), str)
            and item["url"].startswith(("https://", "http://"))
        ] if isinstance(value.get("externalReferences") or [], list) else [],
        dependencies=dependencies.get(bom_ref or "", []),
        source_purls=(
            _cyclonedx_rpm_source_purls(value, _text(value.get("purl")))
            if allow_source_distribution else []
        ),
        source_format="cyclonedx",
        raw={
            key: value[key][:_MAX_TEXT]
            for key in ("type", "author", "description", "publisher")
            if isinstance(value.get(key), str)
        },
    )


def parse_cyclonedx_json(text: str) -> ParseResult:
    """Parse CycloneDX JSON BOMs, flattening nested components with strict bounds."""
    try:
        payload: Any = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ScanParseError(f"Invalid CycloneDX JSON: {exc}") from exc
    if not isinstance(payload, dict) or payload.get("bomFormat") != "CycloneDX":
        raise ScanParseError("CycloneDX JSON must declare bomFormat='CycloneDX'")

    spec_version = _text(payload.get("specVersion"))
    warnings: list[str] = []
    if spec_version and spec_version not in {"1.3", "1.4", "1.5", "1.6", "1.7"}:
        warnings.append(
            f"CycloneDX specVersion {spec_version!r} is not in the tested version set; "
            "known component fields were imported on a best-effort basis."
        )

    dependency_map: dict[str, list[str]] = {}
    raw_dependencies = payload.get("dependencies")
    if isinstance(raw_dependencies, list):
        for entry in raw_dependencies[:_MAX_COMPONENTS]:
            if not isinstance(entry, dict):
                continue
            ref = _text(entry.get("ref"))
            if ref:
                dependency_map[ref] = _strings(entry.get("dependsOn"))

    components: list[ComponentFingerprint] = []
    seen: set[str] = set()
    truncated = False

    def add_component(item: Any, depth: int) -> None:
        nonlocal truncated
        if depth > _MAX_NESTING:
            truncated = True
            return
        if len(components) >= _MAX_COMPONENTS:
            truncated = True
            return
        component = _cyclonedx_component(
            item,
            dependencies=dependency_map,
            allow_source_distribution=spec_version in {"1.6", "1.7"},
        )
        if component is not None:
            identity = component.bom_ref or "|".join(
                (component.name, component.version or "", component.purl or "")
            )
            if identity not in seen:
                seen.add(identity)
                components.append(component)
        if isinstance(item, dict):
            nested = item.get("components")
            if isinstance(nested, list):
                for child in nested:
                    add_component(child, depth + 1)

    metadata = payload.get("metadata")
    if isinstance(metadata, dict):
        root_component = metadata.get("component")
        if isinstance(root_component, dict):
            root_copy = dict(root_component)
            root_copy.setdefault("scope", "application")
            add_component(root_copy, 0)

    raw_components = payload.get("components")
    if isinstance(raw_components, list):
        for item in raw_components:
            add_component(item, 0)
    elif raw_components is not None:
        warnings.append("CycloneDX 'components' must be an array; component inventory was partial.")

    if truncated:
        warnings.append(
            f"CycloneDX component traversal was truncated at {_MAX_COMPONENTS} components "
            f"or nesting depth {_MAX_NESTING}."
        )
    if not components:
        warnings.append("CycloneDX BOM contains no recognizable component records.")
    root_component = metadata.get("component") if isinstance(metadata, dict) else None
    subject_refs = []
    if isinstance(root_component, dict):
        root_ref = _text(root_component.get("bom-ref"))
        if root_ref:
            subject_refs.append(root_ref)
    metadata_tools = metadata.get("tools") if isinstance(metadata, dict) else None
    creators = []
    if isinstance(metadata_tools, dict):
        raw_tools = metadata_tools.get("components")
        if isinstance(raw_tools, list):
            for tool in raw_tools[:100]:
                if isinstance(tool, dict):
                    creator = _text(tool.get("name"))
                    if creator:
                        creators.append(creator)
    bom_version = payload.get("version")
    if not isinstance(bom_version, int) or isinstance(bom_version, bool) or bom_version < 1:
        bom_version = None
    sbom_document = SBOMDocumentMetadata(
        format="cyclonedx",
        spec_version=spec_version,
        document_id=_text(payload.get("bom-ref")),
        serial_number=_text(payload.get("serialNumber")),
        version=bom_version,
        name=_text(root_component.get("name")) if isinstance(root_component, dict) else None,
        created=_text(metadata.get("timestamp")) if isinstance(metadata, dict) else None,
        creators=list(dict.fromkeys(creators))[:100],
        subject_refs=subject_refs,
        image_digests=_cyclonedx_image_digests(
            metadata if isinstance(metadata, dict) else {},
            root_component if isinstance(root_component, dict) else None,
            warnings,
        ),
        raw={
            key: value for key, value in {
                "bomFormat": payload.get("bomFormat"),
                "schema": payload.get("$schema"),
            }.items() if isinstance(value, str)
        },
    )
    return ParseResult(
        parser="cyclonedx_json",
        source_content=text,
        services=[],
        components=components,
        sbom_document=sbom_document,
        warnings=warnings,
    )


def _spdx_package_refs(package: dict[str, Any]) -> tuple[str | None, list[str]]:
    purl = None
    cpes: list[str] = []
    refs = package.get("externalRefs")
    if not isinstance(refs, list):
        return purl, cpes
    for item in refs[:100]:
        if not isinstance(item, dict):
            continue
        reference_type = str(item.get("referenceType") or "").lower()
        locator = _text(item.get("referenceLocator"))
        if not locator:
            continue
        if reference_type == "purl" and purl is None:
            purl = locator
        elif reference_type in {"cpe23type", "cpe22type"}:
            cpes.append(locator)
    return purl, list(dict.fromkeys(cpes))


def _spdx_licenses(package: dict[str, Any]) -> list[str]:
    values: list[str] = []
    for key in ("licenseConcluded", "licenseDeclared"):
        value = _text(package.get(key))
        if value and value not in {"NOASSERTION", "NONE"}:
            values.append(value)
    file_licenses = package.get("licenseInfoInFiles")
    if isinstance(file_licenses, list):
        for value in file_licenses[:100]:
            license_value = _text(value)
            if license_value and license_value not in {"NOASSERTION", "NONE"}:
                values.append(license_value)
    return list(dict.fromkeys(values))


def parse_spdx_json(text: str) -> ParseResult:
    """Parse SPDX 2.2/2.3 JSON packages and DEPENDS_ON relationships."""
    try:
        payload: Any = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ScanParseError(f"Invalid SPDX JSON: {exc}") from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("spdxVersion"), str):
        raise ScanParseError("SPDX JSON must declare a 'spdxVersion' string")
    spdx_version = payload["spdxVersion"]
    warnings: list[str] = []
    if spdx_version not in {"SPDX-2.2", "SPDX-2.3"}:
        warnings.append(
            f"SPDX version {spdx_version!r} is not in the tested 2.2/2.3 set; "
            "known package fields were imported on a best-effort basis."
        )

    raw_packages = payload.get("packages")
    if not isinstance(raw_packages, list):
        raise ScanParseError("SPDX JSON must contain a 'packages' array")

    dependencies: dict[str, list[str]] = {}
    generated_from: dict[str, list[str]] = {}
    relationships = payload.get("relationships")
    if isinstance(relationships, list):
        for relationship in relationships[:_MAX_COMPONENTS * 4]:
            if not isinstance(relationship, dict):
                continue
            source = _text(relationship.get("spdxElementId"))
            target = _text(relationship.get("relatedSpdxElement"))
            kind = _text(relationship.get("relationshipType"))
            if not source or not target:
                continue
            if kind == "DEPENDS_ON":
                dependencies.setdefault(source, []).append(target)
            elif kind == "GENERATED_FROM":
                generated_from.setdefault(source, []).append(target)

    components: list[ComponentFingerprint] = []
    truncated = False
    for package in raw_packages[:_MAX_COMPONENTS]:
        if not isinstance(package, dict):
            continue
        name = _text(package.get("name"))
        if not name:
            continue
        spdx_id = _text(package.get("SPDXID"))
        purl, cpes = _spdx_package_refs(package)
        checksums: dict[str, str] = {}
        raw_checksums = package.get("checksums")
        if isinstance(raw_checksums, list):
            for checksum in raw_checksums[:100]:
                if not isinstance(checksum, dict):
                    continue
                algorithm = _text(checksum.get("algorithm"))
                value = _text(checksum.get("checksumValue"))
                if algorithm and value:
                    checksums[algorithm] = value[:512]
        supplier = _text(package.get("supplier"))
        if supplier and supplier.startswith("Organization: "):
            supplier = supplier.removeprefix("Organization: ")
        elif supplier and supplier.startswith("Person: "):
            supplier = supplier.removeprefix("Person: ")
        refs = []
        download_location = _text(package.get("downloadLocation"))
        if download_location and download_location.startswith(("https://", "http://")):
            refs.append(download_location)
        components.append(ComponentFingerprint(
            spdx_id=spdx_id,
            name=name,
            version=_text(package.get("versionInfo")),
            purl=purl,
            cpe=cpes,
            ecosystem=_purl_ecosystem(purl),
            supplier=supplier,
            scope=_text(package.get("primaryPackagePurpose")),
            licenses=_spdx_licenses(package),
            hashes=checksums,
            external_references=refs,
            dependencies=list(dict.fromkeys(dependencies.get(spdx_id or "", []))),
            source_component_refs=list(dict.fromkeys(generated_from.get(spdx_id or "", []))),
            source_format="spdx",
            raw={
                key: (
                    package[key][:_MAX_TEXT]
                    if isinstance(package[key], str)
                    else package[key]
                )
                for key in ("filesAnalyzed", "packageFileName", "sourceInfo")
                if isinstance(package.get(key), (str, bool))
            },
        ))
    purls_by_spdx_id = {
        component.spdx_id: component.purl
        for component in components
        if component.spdx_id and component.purl
    }
    for component in components:
        if not component.source_component_refs or not component.purl:
            continue
        component.source_purls = list(dict.fromkeys(
            source_purl
            for source_ref in component.source_component_refs
            if (source_purl := _rpm_source_purl(
                purls_by_spdx_id.get(source_ref), component.purl
            )) is not None
        ))
    if len(raw_packages) > _MAX_COMPONENTS:
        truncated = True
    if truncated:
        warnings.append(f"SPDX package inventory was truncated at {_MAX_COMPONENTS} packages.")
    if not components:
        warnings.append("SPDX document contains no recognizable package records.")
    creation_info = payload.get("creationInfo")
    creation_info = creation_info if isinstance(creation_info, dict) else {}
    creators = _strings(creation_info.get("creators"))
    subject_refs = []
    raw_relationships = relationships if isinstance(relationships, list) else []
    for relationship in raw_relationships[:_MAX_COMPONENTS * 4]:
        if not isinstance(relationship, dict):
            continue
        if (
            _text(relationship.get("spdxElementId")) == "SPDXRef-DOCUMENT"
            and _text(relationship.get("relationshipType")) == "DESCRIBES"
        ):
            target = _text(relationship.get("relatedSpdxElement"))
            if target:
                subject_refs.append(target)
    sbom_document = SBOMDocumentMetadata(
        format="spdx",
        spec_version=spdx_version,
        document_id=_text(payload.get("SPDXID")),
        document_namespace=_text(payload.get("documentNamespace")),
        name=_text(payload.get("name")),
        created=_text(creation_info.get("created")),
        creators=creators,
        subject_refs=list(dict.fromkeys(subject_refs))[:_MAX_COMPONENTS],
        image_digests=_spdx_image_digests(raw_packages, subject_refs, warnings),
        raw={
            key: value for key, value in {
                "dataLicense": payload.get("dataLicense"),
                "licenseListVersion": creation_info.get("licenseListVersion"),
            }.items() if isinstance(value, str)
        },
    )
    return ParseResult(
        parser="spdx_json",
        source_content=text,
        services=[],
        components=components,
        sbom_document=sbom_document,
        warnings=warnings,
    )
