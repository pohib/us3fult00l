"""Deterministic vulnerability enrichment and scanner correlation."""

from collections.abc import Sequence
from typing import Any, Literal
from urllib.parse import parse_qsl

from vre.config import settings
from vre.core.exceptions import SourceUnavailableError
from vre.core.models import (
    ComponentAdvisory,
    ComponentAffectedPackage,
    ComponentFingerprint,
    ComponentResearch,
    PoCReference,
    ServiceFingerprint,
    ServiceResearch,
    SourceEvidence,
    VendorVexEvidence,
    VulnerabilityCandidate,
)
from vre.correlation.cpe import to_cpe23
from vre.correlation.evidence_confidence import score_candidate_evidence
from vre.correlation.ghsa_applicability import evaluate_ghsa_advisory
from vre.correlation.identity import normalize_cpe_identity, normalize_product_identity
from vre.correlation.osv_applicability import (
    _component_osv_ecosystem,
    _component_version,
    evaluate_osv_advisory,
)
from vre.correlation.redhat_vex import evaluate_redhat_vex_statuses
from vre.sources.cisa_kev import CISA_KEV_URL, CISAKEVClient
from vre.sources.exploitdb import ExploitDBClient
from vre.sources.github_advisories import GitHubAdvisoryClient
from vre.sources.github_poc import GitHubPoCClient
from vre.sources.nvd import NVDClient
from vre.sources.osv import OSVClient
from vre.sources.redhat_csaf import RedHatVexClient


def _enrich_candidates(
    candidates: list[VulnerabilityCandidate],
) -> tuple[list[VulnerabilityCandidate], list[str], list[str]]:
    if not candidates:
        return [], [], []
    identifiers = list(dict.fromkeys(item.cve_id for item in candidates))
    warnings: list[str] = []
    sources: list[str] = []
    kev_entries: dict[str, dict[str, Any]] = {}
    poc_references: dict[str, list[PoCReference]] = {}
    github_advisories: dict[str, list[dict[str, Any]]] = {}

    sources.append("CISA KEV")
    try:
        with CISAKEVClient(
            timeout=settings.http_timeout_seconds,
            user_agent=settings.http_user_agent,
        ) as client:
            catalog = client.get_catalog()
            kev_entries = {
                cve_id: catalog[cve_id]
                for cve_id in identifiers
                if cve_id in catalog
            }
    except SourceUnavailableError as exc:
        warnings.append(str(exc))

    sources.append("GitHub Security Advisories")
    try:
        with GitHubAdvisoryClient(
            token=settings.github_token,
            timeout=settings.http_timeout_seconds,
            user_agent=settings.http_user_agent,
        ) as client:
            advisory_limit = min(max(settings.github_advisory_query_limit, 1), 100)
            if not settings.github_token:
                advisory_limit = min(
                    advisory_limit,
                    min(max(settings.github_unauthenticated_cve_query_limit, 1), 5),
                )
            for cve_id in identifiers[:advisory_limit]:
                try:
                    github_advisories[cve_id] = client.fetch_by_cve(cve_id)
                except ValueError as exc:
                    warnings.append(
                        f"GitHub Security Advisory lookup skipped for {cve_id}: {exc}"
                    )
                except SourceUnavailableError as exc:
                    warnings.append(
                        f"GitHub Security Advisory lookup failed for {cve_id}: {exc}"
                    )
        if len(identifiers) > advisory_limit:
            warnings.append(
                "GitHub Security Advisory lookup was limited to the first "
                f"{advisory_limit} CVE identifiers."
            )
    except SourceUnavailableError as exc:
        warnings.append(str(exc))

    sources.append("GitHub repository search")
    try:
        with GitHubPoCClient(
            token=settings.github_token,
            timeout=settings.http_timeout_seconds,
            user_agent=settings.http_user_agent,
        ) as client:
            for cve_id in identifiers[:5]:
                poc_references[cve_id] = client.find_references(cve_id)
        if len(identifiers) > 5:
            warnings.append(
                "GitHub PoC search was limited to the first 5 CVE identifiers."
            )
    except SourceUnavailableError as exc:
        warnings.append(str(exc))

    sources.append("Exploit-DB")
    try:
        with ExploitDBClient(
            timeout=max(settings.http_timeout_seconds, 30.0),
            user_agent=settings.http_user_agent,
        ) as client:
            for cve_id in identifiers[:5]:
                poc_references.setdefault(cve_id, []).extend(
                    client.find_references(cve_id)
                )
        if len(identifiers) > 5:
            warnings.append(
                "Exploit-DB search was limited to the first 5 CVE identifiers."
            )
    except SourceUnavailableError as exc:
        warnings.append(str(exc))

    enriched: list[VulnerabilityCandidate] = []
    for candidate in candidates:
        updated = candidate
        advisory_aliases: list[str] = []
        advisory_evidence: list[SourceEvidence] = []
        advisory_description = ""
        advisory_severity: str | None = None
        advisory_cvss_score: float | None = None
        advisory_cvss_vector: str | None = None
        advisory_published: str | None = None
        advisory_modified: str | None = None
        for advisory in github_advisories.get(candidate.cve_id, []):
            ghsa_id = advisory.get("ghsa_id")
            if isinstance(ghsa_id, str) and ghsa_id.strip():
                advisory_aliases.append(ghsa_id.upper())
            url = advisory.get("html_url")
            if isinstance(url, str) and url.startswith("https://github.com/advisories/"):
                advisory_evidence.append(
                    SourceEvidence(
                        source="GitHub Security Advisories",
                        url=url,
                        note=(
                            f"Reviewed GitHub Security Advisory {ghsa_id or 'record'}; "
                            "this is source metadata, not target applicability evidence."
                        ),
                    )
                )
            if not advisory_description and isinstance(advisory.get("summary"), str):
                advisory_description = advisory["summary"][:1000]
            if advisory_severity is None and isinstance(advisory.get("severity"), str):
                advisory_severity = advisory["severity"].lower()
            cvss = advisory.get("cvss")
            if isinstance(cvss, dict):
                score = cvss.get("score")
                if (
                    isinstance(score, (int, float))
                    and not isinstance(score, bool)
                    and 0 <= score <= 10
                ):
                    advisory_cvss_score = float(score)
                vector = cvss.get("vector_string")
                if isinstance(vector, str) and vector.strip():
                    advisory_cvss_vector = vector[:256]
            advisory_published = advisory_published or advisory.get("published_at")
            advisory_modified = advisory_modified or advisory.get("updated_at")
        if github_advisories.get(candidate.cve_id):
            updated = updated.model_copy(
                update={
                    "aliases": list(dict.fromkeys([*updated.aliases, *advisory_aliases])),
                    "description": updated.description or advisory_description,
                    "severity": updated.severity or advisory_severity,
                    "cvss_score": (
                        updated.cvss_score
                        if updated.cvss_score is not None
                        else advisory_cvss_score
                    ),
                    "cvss_vector": updated.cvss_vector or advisory_cvss_vector,
                    "published": updated.published or advisory_published,
                    "last_modified": updated.last_modified or advisory_modified,
                    "evidence": [*updated.evidence, *advisory_evidence],
                }
            )
        references = [
            *candidate.poc_references,
            *poc_references.get(candidate.cve_id, []),
        ]
        references = list({item.url: item for item in references}.values())
        if references:
            updated = updated.model_copy(
                update={
                    "public_poc": candidate.public_poc or bool(references),
                    "poc_validated": False,
                    "poc_references": references,
                }
            )
        kev_entry = kev_entries.get(candidate.cve_id)
        if kev_entry is not None:
            updated = updated.model_copy(
                update={
                    "kev": True,
                    "exploitation_status": "known_exploited",
                    "evidence": [
                        *updated.evidence,
                        SourceEvidence(
                            source="CISA KEV",
                            url=CISA_KEV_URL,
                            note=(
                                "Listed in CISA KEV. Vendor: "
                                + str(kev_entry.get("vendorProject", "unknown"))
                                + "; product: "
                                + str(kev_entry.get("product", "unknown"))
                                + "; date added: "
                                + str(kev_entry.get("dateAdded", "unknown"))
                                + "; required action: "
                                + str(kev_entry.get("requiredAction", "not specified"))
                                + ". KEV membership indicates exploitation in the wild, "
                                "not that this specific host is vulnerable."
                            ),
                        ),
                    ],
                }
            )
        evidence_score, evidence_factors = score_candidate_evidence(updated)
        updated = updated.model_copy(
            update={
                "evidence_confidence_score": evidence_score,
                "evidence_confidence_factors": evidence_factors,
            }
        )
        enriched.append(updated)
    return enriched, warnings, sources


def _rpm_source_component(
    component: ComponentFingerprint, source_purl: str
) -> ComponentFingerprint | None:
    """Build a source-package view only from a matching explicit RPM source PURL."""
    binary_purl = component.purl
    if (
        not isinstance(binary_purl, str)
        or not binary_purl.startswith("pkg:rpm/")
        or not source_purl.startswith("pkg:rpm/")
    ):
        return None

    def parse(value: str) -> tuple[str, str, str, dict[str, str]] | None:
        path, separator, query = value[4:].partition("?")
        package_path = path.split("#", 1)[0]
        parts = package_path.split("/")
        if len(parts) != 3 or parts[0].casefold() != "rpm":
            return None
        package_segment = parts[2]
        if "@" not in package_segment:
            return None
        name, version = package_segment.rsplit("@", 1)
        if not name or not version or ":" in version:
            return None
        pairs = (
            parse_qsl(query.split("#", 1)[0], keep_blank_values=True)
            if separator else []
        )
        if len({key.casefold() for key, _ in pairs}) != len(pairs):
            return None
        qualifiers = {key.casefold(): value for key, value in pairs}
        return parts[1].casefold(), name, version, qualifiers

    binary = parse(binary_purl)
    source = parse(source_purl)
    if binary is None or source is None:
        return None
    binary_namespace, _, binary_version, binary_qualifiers = binary
    if component.version and component.version != binary_version:
        return None
    source_namespace, source_name, source_version, source_qualifiers = source
    if (
        source_namespace != binary_namespace
        or source_qualifiers.get("arch", "").casefold() not in {"src", "nosrc"}
        or bool(binary_qualifiers.get("distro")) != bool(source_qualifiers.get("distro"))
        or (
            binary_qualifiers.get("distro", "").casefold()
            != source_qualifiers.get("distro", "").casefold()
        )
    ):
        return None
    epoch = source_qualifiers.get("epoch", "0")
    if not epoch.isdigit():
        return None
    source_component = component.model_copy(
        update={
            "name": source_name,
            "version": source_version,
            "purl": source_purl,
            "source_purls": [],
            "source_component_refs": [],
        }
    )
    if _component_osv_ecosystem(source_component) is None:
        return None
    return source_component


def _source_component_ref(component: ComponentFingerprint) -> str | None:
    if len(component.source_purls) != 1 or len(component.source_component_refs) != 1:
        return None
    return component.source_component_refs[0]


def research_components(
    components: Sequence[ComponentFingerprint],
) -> tuple[list[ComponentResearch], list[str], list[str]]:
    """Correlate SBOM components with NVD CPE candidates and OSV ecosystem advisories."""
    notes_by_component: dict[int, list[str]] = {}
    cpe_groups: dict[str, list[int]] = {}
    osv_groups: dict[str, tuple[str, str | None, list[int], str | None, str]] = {}
    osv_supported_types = {
        "pypi", "npm", "maven", "cargo", "golang", "nuget", "gem",
        "hex", "pub", "swift", "cocoapods", "composer", "cran", "hackage",
    }

    for index, component in enumerate(components):
        for raw_cpe in component.cpe:
            normalized = to_cpe23(raw_cpe)
            if normalized is None:
                notes_by_component.setdefault(index, []).append(
                    f"Skipped unsupported or ambiguous SBOM CPE value: {raw_cpe}"
                )
                continue
            cpe_groups.setdefault(normalized, []).append(index)
        if component.purl:
            purl = component.purl.strip()
            purl_type = (
                purl[4:].split("/", 1)[0].casefold()
                if purl.startswith("pkg:") and "/" in purl[4:]
                else ""
            )
            purl_path = (
                purl[4:].split("?", 1)[0].split("#", 1)[0]
                if purl.startswith("pkg:")
                else ""
            )
            purl_segment = purl_path.rsplit("/", 1)[-1]
            purl_versioned = "@" in purl_segment
            purl_version = purl_segment.rsplit("@", 1)[1] if purl_versioned else None
            if (
                purl_versioned
                and component.version
                and purl_version != component.version
            ):
                notes_by_component.setdefault(index, []).append(
                    "OSV lookup skipped: PURL version conflicts with the SBOM component "
                    "version; reconcile the component identity before advisory lookup."
                )
            elif purl_type == "deb":
                query_parts = purl[4:].split("?", 1)
                qualifiers = (
                    dict(parse_qsl(query_parts[1].split("#", 1)[0], keep_blank_values=True))
                    if len(query_parts) == 2
                    else {}
                )
                distro = qualifiers.get("distro", "").casefold()
                if not (distro.startswith("debian-") or distro.startswith("ubuntu-")):
                    notes_by_component.setdefault(index, []).append(
                        "OSV lookup skipped: Debian-family package PURL must include a "
                        "recognized distro qualifier (debian-* or ubuntu-*)."
                    )
                elif (purl_versioned and not purl_version) or (
                    not purl_versioned and not component.version
                ):
                    notes_by_component.setdefault(index, []).append(
                        "OSV lookup not attempted: PURL and component record contain "
                        "no exact version."
                    )
                else:
                    query_key = purl if purl_versioned else f"{purl}@{component.version}"
                    if query_key not in osv_groups:
                        osv_groups[query_key] = (
                            purl,
                            None if purl_versioned else component.version,
                            [],
                            None,
                            "component",
                        )
                    osv_groups[query_key][2].append(index)
            elif purl_type in {"apk", "rpm"}:
                if (purl_versioned and not purl_version) or (
                    not purl_versioned and not component.version
                ):
                    notes_by_component.setdefault(index, []).append(
                        "OSV lookup not attempted: distro package PURL and component record "
                        "contain no exact version."
                    )
                else:
                    ecosystem = _component_osv_ecosystem(component)
                    if ecosystem is None:
                        notes_by_component.setdefault(index, []).append(
                            "OSV lookup skipped: distro PURL requires supported, "
                            "non-conflicting release/product ecosystem metadata."
                        )
                    else:
                        query_key = (
                            f"{purl if purl_versioned else f'{purl}@{component.version}'}"
                            f"|ecosystem={ecosystem}"
                        )
                        if query_key not in osv_groups:
                            osv_groups[query_key] = (
                                purl,
                                None if purl_versioned else component.version,
                                [],
                                ecosystem,
                                "component",
                            )
                        osv_groups[query_key][2].append(index)
            elif purl_type not in osv_supported_types:
                notes_by_component.setdefault(index, []).append(
                    "OSV lookup skipped: unsupported or unrecognized PURL type "
                    f"'{purl_type or 'unknown'}'."
                )
            elif (purl_versioned and not purl_version) or (
                not purl_versioned and not component.version
            ):
                notes_by_component.setdefault(index, []).append(
                    "OSV lookup not attempted: PURL and component record contain no exact version."
                )
            else:
                query_key = purl if purl_versioned else f"{purl}@{component.version}"
                if query_key not in osv_groups:
                    osv_groups[query_key] = (
                        purl,
                        None if purl_versioned else component.version,
                        [],
                        None,
                        "component",
                    )
                osv_groups[query_key][2].append(index)
        elif not component.cpe:
            notes_by_component.setdefault(index, []).append(
                "No CPE or PURL identifier is available; CVE lookup was not attempted."
            )

        if component.source_purls:
            if not isinstance(component.purl, str) or not component.purl.startswith("pkg:rpm/"):
                notes_by_component.setdefault(index, []).append(
                    "Source-package OSV lookup skipped: explicit RPM binary PURL is missing."
                )
            else:
                for source_purl in component.source_purls[:20]:
                    source_component = _rpm_source_component(component, source_purl)
                    if source_component is None:
                        notes_by_component.setdefault(index, []).append(
                            "Source-package OSV lookup skipped: source PURL does not preserve "
                            "a matching RPM vendor namespace, distro release, source architecture, "
                            "exact version, and supported ecosystem."
                        )
                        continue
                    source_ecosystem = _component_osv_ecosystem(source_component)
                    query_key = (
                        f"source:{source_purl}|ecosystem={source_ecosystem}"
                    )
                    if query_key not in osv_groups:
                        osv_groups[query_key] = (
                            source_purl,
                            None,
                            [],
                            source_ecosystem,
                            "source_package",
                        )
                    osv_groups[query_key][2].append(index)

    warnings: list[str] = []
    sources: list[str] = []
    candidates_by_component: dict[int, dict[str, VulnerabilityCandidate]] = {}
    unique_candidates: dict[str, VulnerabilityCandidate] = {}
    completed: set[int] = set()
    failed: set[int] = set()
    deferred: set[int] = set()

    query_groups = list(cpe_groups.items())
    query_limit = 50 if settings.nvd_api_key else 5
    selected_queries = query_groups[:query_limit]
    if len(query_groups) > query_limit:
        warnings.append(
            f"NVD component lookup budget reached ({query_limit} unique CPE queries); "
            f"{len(query_groups) - query_limit} component CPE queries were deferred."
        )

    if selected_queries:
        sources.append("NVD CPE")
        try:
            with NVDClient(
                api_key=settings.nvd_api_key,
                timeout=settings.http_timeout_seconds,
                user_agent=settings.http_user_agent,
            ) as client:
                for query_position, (cpe, indexes) in enumerate(selected_queries):
                    try:
                        matches = client.fetch_by_cpe(cpe)
                    except SourceUnavailableError as exc:
                        warnings.append(str(exc))
                        failed.update(indexes)
                        for _, remaining_indexes in selected_queries[query_position + 1:]:
                            deferred.update(remaining_indexes)
                        break
                    completed.update(indexes)
                    for candidate in matches:
                        unique_candidates.setdefault(candidate.cve_id, candidate)
                        for index in indexes:
                            candidates_by_component.setdefault(index, {}).setdefault(
                                candidate.cve_id, candidate
                            )
        except SourceUnavailableError as exc:
            warnings.append(str(exc))
            failed.update(
                index for _, indexes in selected_queries for index in indexes
            )

    selected_indexes = {
        index for _, indexes in selected_queries for index in indexes
    }
    for _, indexes in query_groups[query_limit:]:
        deferred.update(indexes)
    deferred.update(selected_indexes - completed - failed)

    enriched, extra_warnings, extra_sources = _enrich_candidates(
        list(unique_candidates.values())
    )
    warnings.extend(extra_warnings)
    sources.extend(extra_sources)
    enriched_by_id = {candidate.cve_id: candidate for candidate in enriched}

    advisories_by_component: dict[int, dict[str, ComponentAdvisory]] = {}
    osv_completed: set[int] = set()
    osv_failed: set[int] = set()
    osv_deferred: set[int] = set()
    osv_queries = list(osv_groups.items())
    osv_limit = min(max(settings.osv_component_query_limit, 1), 500)
    selected_osv_queries = osv_queries[:osv_limit]
    if len(osv_queries) > osv_limit:
        warnings.append(
            f"OSV component lookup budget reached ({osv_limit} unique PURL/version queries); "
            f"{len(osv_queries) - osv_limit} component queries were deferred."
        )
    if selected_osv_queries:
        sources.append("OSV")
        try:
            with OSVClient(
                timeout=settings.http_timeout_seconds,
                user_agent=settings.http_user_agent,
            ) as client:
                for query_position, (
                    query_key, (purl, version, indexes, ecosystem, query_origin)
                ) in enumerate(selected_osv_queries):
                    try:
                        advisories = (
                            client.fetch_by_purl(purl, version)
                            if ecosystem is None
                            else client.fetch_by_purl(purl, version, ecosystem=ecosystem)
                        )
                    except (SourceUnavailableError, ValueError) as exc:
                        warnings.append(f"OSV lookup failed for {query_key}: {exc}")
                        osv_failed.update(indexes)
                        for _, (_, _, remaining_indexes, _, _) in selected_osv_queries[
                            query_position + 1:
                        ]:
                            osv_deferred.update(remaining_indexes)
                        break
                    osv_completed.update(indexes)
                    for index in indexes:
                        target = advisories_by_component.setdefault(index, {})
                        source_component = (
                            _rpm_source_component(components[index], purl)
                            if query_origin == "source_package"
                            else None
                        )
                        applicability_subject = (
                            source_component
                            if source_component is not None
                            else components[index]
                        )
                        source_ref = (
                            _source_component_ref(components[index])
                            if query_origin == "source_package"
                            else None
                        )
                        for advisory in advisories:
                            applicability, reason = evaluate_osv_advisory(
                                advisory, applicability_subject
                            )
                            assessed = advisory.model_copy(
                                update={
                                    "queried_purl": advisory.queried_purl or purl,
                                    "applicability_subject": query_origin,
                                    "source_component_ref": source_ref,
                                    "component_applicability": applicability,
                                    "component_applicability_reason": reason,
                                }
                            )
                            advisory_key = (
                                f"{query_origin}:{assessed.advisory_id}:"
                                f"{assessed.queried_purl or purl}"
                            )
                            target.setdefault(advisory_key, assessed)
        except SourceUnavailableError as exc:
            warnings.append(str(exc))
            osv_failed.update(
                index
                for _, (_, _, indexes, _, _) in selected_osv_queries
                for index in indexes
            )
    for _, (_, _, indexes, _, _) in osv_queries[osv_limit:]:
        osv_deferred.update(indexes)
    selected_osv_indexes = {
        index
        for _, (_, _, indexes, _, _) in selected_osv_queries
        for index in indexes
    }
    osv_deferred.update(selected_osv_indexes - osv_completed - osv_failed)

    ghsa_queries: dict[str, list[int]] = {}
    for index, candidates in candidates_by_component.items():
        for cve_id in candidates:
            ghsa_queries.setdefault(cve_id, []).append(index)
    ghsa_items = list(ghsa_queries.items())
    ghsa_limit = min(max(settings.github_advisory_query_limit, 1), 100)
    if not settings.github_token:
        ghsa_limit = min(
            ghsa_limit,
            min(max(settings.github_unauthenticated_cve_query_limit, 1), 5),
        )
    selected_ghsa_queries = ghsa_items[:ghsa_limit]
    ghsa_completed: set[int] = set()
    ghsa_failed: set[int] = set()
    ghsa_deferred: set[int] = set()
    if len(ghsa_items) > ghsa_limit:
        warnings.append(
            "GitHub Security Advisory component lookup budget reached "
            f"({ghsa_limit} unique CVE queries); "
            f"{len(ghsa_items) - ghsa_limit} queries were deferred."
        )
    if selected_ghsa_queries:
        sources.append("GitHub Security Advisories")
        try:
            with GitHubAdvisoryClient(
                token=settings.github_token,
                timeout=settings.http_timeout_seconds,
                user_agent=settings.http_user_agent,
            ) as client:
                for cve_id, indexes in selected_ghsa_queries:
                    try:
                        records = client.fetch_by_cve(cve_id)
                    except (SourceUnavailableError, ValueError) as exc:
                        warnings.append(
                            f"GitHub Security Advisory component lookup failed for {cve_id}: {exc}"
                        )
                        ghsa_failed.update(indexes)
                        continue
                    ghsa_completed.update(indexes)
                    for index in indexes:
                        component = components[index]
                        target = advisories_by_component.setdefault(index, {})
                        for record in records:
                            ghsa_id = record.get("ghsa_id")
                            if not isinstance(ghsa_id, str):
                                continue
                            packages: list[ComponentAffectedPackage] = []
                            ranges: list[str] = []
                            raw_packages = record.get("vulnerabilities")
                            if isinstance(raw_packages, list):
                                for package in raw_packages[:100]:
                                    if not isinstance(package, dict):
                                        continue
                                    ecosystem = package.get("ecosystem")
                                    name = package.get("name")
                                    vulnerable_range = package.get("vulnerable_version_range")
                                    if not all(isinstance(value, str) and value for value in (
                                        ecosystem, name, vulnerable_range
                                    )):
                                        continue
                                    range_record: dict[str, object] = {
                                        "type": "GHSA",
                                        "vulnerable_version_range": vulnerable_range,
                                    }
                                    patched = package.get("first_patched_version")
                                    if isinstance(patched, str) and patched:
                                        range_record["first_patched_version"] = patched
                                    packages.append(
                                        ComponentAffectedPackage(
                                            ecosystem=ecosystem,
                                            name=name,
                                            ranges=[range_record],
                                        )
                                    )
                                    ranges.append(vulnerable_range)
                            advisory = ComponentAdvisory(
                                source="GitHub Security Advisories",
                                advisory_id=ghsa_id,
                                aliases=[cve_id],
                                summary=str(record.get("summary") or ""),
                                details=str(record.get("description") or ""),
                                published=record.get("published_at"),
                                modified=record.get("updated_at"),
                                references=[str(record.get("html_url") or "")],
                                affected_ranges=ranges,
                                affected_packages=packages,
                                queried_purl=component.purl,
                                queried_version=(
                                    component.version or _component_version(component) or ""
                                ),
                            )
                            applicability, reason = evaluate_ghsa_advisory(
                                advisory, component
                            )
                            assessed = advisory.model_copy(
                                update={
                                    "component_applicability": applicability,
                                    "component_applicability_reason": reason,
                                }
                            )
                            advisory_key = (
                                f"GHSA:{ghsa_id}:{component.purl or component.name}"
                            )
                            target.setdefault(advisory_key, assessed)
        except SourceUnavailableError as exc:
            warnings.append(str(exc))
            ghsa_failed.update(
                index for _, indexes in selected_ghsa_queries for index in indexes
            )
    for _, indexes in ghsa_items[ghsa_limit:]:
        ghsa_deferred.update(indexes)
    selected_ghsa_indexes = {
        index for _, indexes in selected_ghsa_queries for index in indexes
    }
    ghsa_deferred.update(selected_ghsa_indexes - ghsa_completed - ghsa_failed)

    # Vendor VEX is queried only for RPM components with an explicit CPE identity.
    # Red Hat's product/component relationship, package identity, and product stream are
    # matched independently of the installed EVR so fixed-build thresholds can be evaluated.
    vendor_vex_by_component: dict[int, list[VendorVexEvidence]] = {}
    vendor_vex_queries: dict[str, list[int]] = {}
    for index, component in enumerate(components):
        if not (
            isinstance(component.purl, str)
            and component.purl.startswith("pkg:rpm/")
            and component.cpe
        ):
            continue
        normalized_cpes = {
            normalized
            for raw in component.cpe
            if (normalized := to_cpe23(raw)) is not None
        }
        if not normalized_cpes:
            continue
        for cve_id in candidates_by_component.get(index, {}):
            vendor_vex_queries.setdefault(cve_id, []).append(index)

    vendor_vex_items = list(vendor_vex_queries.items())
    vendor_vex_limit = 20
    selected_vendor_vex = vendor_vex_items[:vendor_vex_limit]
    if len(vendor_vex_items) > vendor_vex_limit:
        warnings.append(
            "Red Hat CSAF VEX lookup budget reached (20 unique CVE documents); "
            f"{len(vendor_vex_items) - vendor_vex_limit} documents were deferred."
        )
    if selected_vendor_vex:
        sources.append("Red Hat CSAF VEX")
        try:
            with RedHatVexClient(
                timeout=settings.http_timeout_seconds,
                user_agent=settings.http_user_agent,
            ) as client:
                for cve_id, indexes in selected_vendor_vex:
                    try:
                        vex_document = client.fetch_by_cve(cve_id)
                    except (SourceUnavailableError, ValueError) as exc:
                        warnings.append(
                            f"Red Hat CSAF VEX lookup failed for {cve_id}: {exc}"
                        )
                        continue
                    if vex_document is None:
                        for index in indexes:
                            notes_by_component.setdefault(index, []).append(
                                f"Red Hat CSAF VEX has no published document for {cve_id}."
                            )
                        continue
                    for index in indexes:
                        component = components[index]
                        evaluated = evaluate_redhat_vex_statuses(
                            component, list(vex_document.statuses)
                        )
                        matched_statuses = [item for item, _ in evaluated]
                        for item, result in evaluated:
                            vendor_vex_by_component.setdefault(index, []).append(
                                VendorVexEvidence(
                                    cve_id=vex_document.cve_id,
                                    status=item.status,
                                    source_url=vex_document.source_url,
                                    document_version=vex_document.document_version,
                                    canonical_sha256=vex_document.canonical_sha256,
                                    product_id=item.product_id,
                                    component_product_id=item.component_product_id,
                                    component_purl=item.component_purl,
                                    product_cpe=item.product_cpe,
                                    vendor_fix_urls=list(item.vendor_fix_urls),
                                    package_applicability=result.applicability,
                                    package_applicability_reason=result.reason,
                                )
                            )
                        if not matched_statuses:
                            notes_by_component.setdefault(index, []).append(
                                f"Red Hat CSAF VEX document for {cve_id} did not contain "
                                "a matching Red Hat RPM package identity and product stream."
                            )
        except SourceUnavailableError as exc:
            warnings.append(str(exc))

    for _, indexes in vendor_vex_items[vendor_vex_limit:]:
        for index in indexes:
            notes_by_component.setdefault(index, []).append(
                "Red Hat CSAF VEX lookup deferred by the per-run document budget."
            )

    results: list[ComponentResearch] = []
    for index, component in enumerate(components):
        component_completed = index in completed
        component_failed = index in failed
        component_deferred = index in deferred
        if component_failed and (component_completed or component_deferred):
            status: Literal[
                "not_attempted", "completed", "partial", "failed", "deferred"
            ] = "partial"
        elif component_failed:
            status = "failed"
        elif component_deferred and component_completed:
            status = "partial"
        elif component_deferred:
            status = "deferred"
        elif component_completed:
            status = "completed"
        else:
            status = "not_attempted"
        results.append(
            ComponentResearch(
                component=component,
                candidates=[
                    enriched_by_id[cve_id]
                    for cve_id in candidates_by_component.get(index, {})
                    if cve_id in enriched_by_id
                ],
                advisories=list(advisories_by_component.get(index, {}).values()),
                vendor_vex_evidence=vendor_vex_by_component.get(index, []),
                notes=notes_by_component.get(index, []),
                osv_lookup_status=(
                    "partial"
                    if index in osv_failed and (index in osv_completed or index in osv_deferred)
                    else "failed"
                    if index in osv_failed
                    else "partial"
                    if index in osv_deferred and index in osv_completed
                    else "deferred"
                    if index in osv_deferred
                    else "completed"
                    if index in osv_completed
                    else "not_attempted"
                ),
                ghsa_lookup_status=(
                    "partial"
                    if index in ghsa_failed and (index in ghsa_completed or index in ghsa_deferred)
                    else "failed"
                    if index in ghsa_failed
                    else "partial"
                    if index in ghsa_deferred and index in ghsa_completed
                    else "deferred"
                    if index in ghsa_deferred
                    else "completed"
                    if index in ghsa_completed
                    else "not_attempted"
                ),
                lookup_status=status,
            )
        )
    return results, warnings, list(dict.fromkeys(sources))


def research_cves(
    cve_ids: Sequence[str],
) -> tuple[list[VulnerabilityCandidate], list[str], list[str]]:
    """Enrich scanner-reported CVE IDs; a scanner match is not proof of applicability."""
    identifiers = list(dict.fromkeys(item.upper() for item in cve_ids))
    if not identifiers:
        return [], [], []

    warnings: list[str] = []
    sources = ["NVD"]
    nvd_candidates: list[VulnerabilityCandidate] = []
    try:
        with NVDClient(
            api_key=settings.nvd_api_key,
            timeout=settings.http_timeout_seconds,
            user_agent=settings.http_user_agent,
        ) as client:
            nvd_candidates = client.fetch_by_ids(identifiers)
    except SourceUnavailableError as exc:
        warnings.append(str(exc))

    found_ids = {item.cve_id for item in nvd_candidates}
    for cve_id in identifiers:
        if cve_id not in found_ids:
            nvd_candidates.append(
                VulnerabilityCandidate(
                    cve_id=cve_id,
                    affected="unknown",
                    confidence="unverified",
                )
            )
    enriched, extra_warnings, extra_sources = _enrich_candidates(nvd_candidates)
    warnings.extend(extra_warnings)
    sources.extend(extra_sources)
    for cve_id in identifiers:
        if cve_id not in found_ids:
            warnings.append(
                f"{cve_id} was not found in NVD; scanner-reported ID remains unverified."
            )
    return enriched, warnings, sources


def research_services(
    services: Sequence[ServiceFingerprint],
) -> tuple[list[ServiceResearch], list[str], list[str]]:
    """Research unique service fingerprints and fan results out to duplicate endpoints."""
    service_notes: dict[int, list[str]] = {}
    cpe_groups: dict[str, list[int]] = {}
    keyword_groups: dict[str, list[int]] = {}

    for index, service in enumerate(services):
        if service.state.casefold() != "open":
            service_notes.setdefault(index, []).append(
                f"Skipped vulnerability lookup: Nmap state is '{service.state}', "
                "not confirmed open."
            )
            continue
        if service.cpe:
            scanner_identity = (
                normalize_product_identity(service.product) if service.product else None
            )
            reported_conflicts: set[tuple[str, str]] = set()
            for raw_cpe in service.cpe:
                normalized = to_cpe23(raw_cpe)
                if normalized is None:
                    service_notes.setdefault(index, []).append(
                        f"Skipped unsupported or ambiguous CPE value: {raw_cpe}"
                    )
                    continue
                cpe_identity = normalize_cpe_identity(normalized)
                if (
                    scanner_identity is not None
                    and scanner_identity.alias_matched
                    and cpe_identity is not None
                    and cpe_identity.alias_matched
                    and scanner_identity.key != cpe_identity.key
                ):
                    conflict = (scanner_identity.product, cpe_identity.product)
                    if conflict not in reported_conflicts:
                        service_notes.setdefault(index, []).append(
                            "Product identity conflict: scanner fingerprint identifies "
                            f"{scanner_identity.vendor} {scanner_identity.product}, while "
                            f"CPE identifies {cpe_identity.vendor} {cpe_identity.product}. "
                            "The CPE is retained as source evidence; applicability is not "
                            "inferred from this identity comparison."
                        )
                        reported_conflicts.add(conflict)
                cpe_groups.setdefault(normalized, []).append(index)
        elif service.product and service.version:
            identity = normalize_product_identity(service.product)
            product_name = identity.product if identity is not None else service.product
            keyword = f"{product_name} {service.version}"
            keyword_groups.setdefault(keyword, []).append(index)
        elif service.identity_hints:
            for hint in service.identity_hints:
                keyword_groups.setdefault(hint, []).append(index)

    warnings: list[str] = []
    sources: list[str] = []
    candidates_by_service: dict[int, dict[str, VulnerabilityCandidate]] = {}
    unique_candidates: dict[str, VulnerabilityCandidate] = {}
    completed_indexes: set[int] = set()
    failed_indexes: set[int] = set()
    deferred_indexes: set[int] = set()

    query_groups = [
        ("cpe", key, indexes) for key, indexes in cpe_groups.items()
    ] + [
        ("keyword", key, indexes) for key, indexes in keyword_groups.items()
    ]
    query_limit = 50 if settings.nvd_api_key else 5
    selected_queries = query_groups[:query_limit]
    if len(query_groups) > query_limit:
        warnings.append(
            f"NVD lookup budget reached ({query_limit} unique queries); "
            f"{len(query_groups) - query_limit} unique service lookup queries were deferred."
        )

    if any(item[0] == "cpe" for item in selected_queries):
        sources.append("NVD CPE")
    if any(item[0] == "keyword" for item in selected_queries):
        sources.append("NVD keyword search")
    if selected_queries:
        try:
            with NVDClient(
                api_key=settings.nvd_api_key,
                timeout=settings.http_timeout_seconds,
                user_agent=settings.http_user_agent,
            ) as client:
                for query_position, (query_type, query, indexes) in enumerate(selected_queries):
                    try:
                        if query_type == "cpe":
                            matches = client.fetch_by_cpe(query)
                            source_name = "NVD CPE applicability"
                            note = (
                                "Returned by NVD for the supplied CPE. Distribution backports "
                                "and target applicability still require verification."
                            )
                        else:
                            matches = client.fetch_by_keyword(query, limit=20)
                            source_name = "NVD keyword search"
                            note = (
                                f"Description keyword candidate for '{query}'. "
                                "This is not a product/version applicability match."
                            )
                    except SourceUnavailableError as exc:
                        warnings.append(str(exc))
                        failed_indexes.update(indexes)
                        for _, _, remaining_indexes in selected_queries[query_position + 1:]:
                            deferred_indexes.update(remaining_indexes)
                        break

                    completed_indexes.update(indexes)
                    for candidate in matches:
                        confidence = "low" if query_type == "keyword" else candidate.confidence
                        enriched_candidate = candidate.model_copy(
                            update={
                                "confidence": confidence,
                                "evidence": [
                                    *candidate.evidence,
                                    SourceEvidence(
                                        source=source_name,
                                        url=f"https://nvd.nist.gov/vuln/detail/{candidate.cve_id}",
                                        note=note,
                                    ),
                                ],
                            }
                        )
                        unique_candidates.setdefault(
                            enriched_candidate.cve_id, enriched_candidate
                        )
                        for index in indexes:
                            candidates_by_service.setdefault(index, {}).setdefault(
                                enriched_candidate.cve_id, enriched_candidate
                            )
        except SourceUnavailableError as exc:
            warnings.append(str(exc))
            failed_indexes.update(
                index for _, _, indexes in selected_queries for index in indexes
            )

    selected_indexes = {
        index for _, _, indexes in selected_queries for index in indexes
    }
    for _, _, indexes in query_groups[query_limit:]:
        deferred_indexes.update(indexes)
    deferred_indexes.update(selected_indexes - completed_indexes - failed_indexes)
    for index in deferred_indexes:
        service_notes.setdefault(index, []).append(
            "NVD lookup was deferred by the per-analysis query budget or an earlier "
            "source failure; no-CVE conclusions are not available for this service."
        )
    for index in failed_indexes:
        service_notes.setdefault(index, []).append(
            "NVD lookup failed for this service; no-CVE conclusions are not available."
        )

    all_candidates = list(unique_candidates.values())
    enriched, extra_warnings, extra_sources = _enrich_candidates(all_candidates)
    warnings.extend(extra_warnings)
    sources.extend(extra_sources)
    enriched_by_id = {candidate.cve_id: candidate for candidate in enriched}

    results: list[ServiceResearch] = []
    for index, service in enumerate(services):
        completed = index in completed_indexes
        failed = index in failed_indexes
        deferred = index in deferred_indexes
        lookup_status: Literal[
            "not_attempted", "completed", "partial", "failed", "deferred"
        ]
        if failed and (completed or deferred):
            lookup_status = "partial"
        elif failed:
            lookup_status = "failed"
        elif deferred and completed:
            lookup_status = "partial"
        elif deferred:
            lookup_status = "deferred"
        elif completed:
            lookup_status = "completed"
        else:
            lookup_status = "not_attempted"
        results.append(
            ServiceResearch(
                fingerprint=service,
                candidates=[
                    enriched_by_id[cve_id]
                    for cve_id in candidates_by_service.get(index, {})
                    if cve_id in enriched_by_id
                ],
                notes=service_notes.get(index, []),
                lookup_status=lookup_status,
            )
        )
    return results, warnings, list(dict.fromkeys(sources))
