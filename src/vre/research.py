"""Deterministic vulnerability enrichment and scanner correlation."""

from collections.abc import Sequence
from typing import Any, Literal

from vre.config import settings
from vre.core.exceptions import SourceUnavailableError
from vre.core.models import (
    PoCReference,
    ServiceFingerprint,
    ServiceResearch,
    SourceEvidence,
    VulnerabilityCandidate,
)
from vre.correlation.cpe import to_cpe23
from vre.correlation.identity import normalize_cpe_identity, normalize_product_identity
from vre.sources.cisa_kev import CISA_KEV_URL, CISAKEVClient
from vre.sources.exploitdb import ExploitDBClient
from vre.sources.github_poc import GitHubPoCClient
from vre.sources.nvd import NVDClient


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
        enriched.append(updated)
    return enriched, warnings, sources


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
