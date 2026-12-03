"""Deterministic vulnerability enrichment and scanner correlation."""

from collections.abc import Sequence
from typing import Any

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
    """Look up CVEs for scanner-provided CPEs without guessing missing CPE components."""
    results: list[ServiceResearch] = []
    pending: list[tuple[int, VulnerabilityCandidate]] = []
    warnings: list[str] = []
    sources: list[str] = []
    lookups: list[tuple[int, str]] = []
    keyword_lookups: list[tuple[int, str]] = []
    service_notes: dict[int, list[str]] = {}

    for index, service in enumerate(services):
        if service.state != "open":
            service_notes.setdefault(index, []).append(
                f"Skipped vulnerability lookup because Nmap state is '{service.state}', not confirmed open."
            )
            continue
        for raw_cpe in service.cpe:
            normalized = to_cpe23(raw_cpe)
            if normalized is None:
                service_notes.setdefault(index, []).append(
                    f"Skipped unsupported or ambiguous CPE value: {raw_cpe}"
                )
                continue
            lookups.append((index, normalized))
        if not service.cpe and service.product and service.version:
            keyword_lookups.append((index, f"{service.product} {service.version}"))

    if lookups or keyword_lookups:
        if lookups:
            sources.append("NVD CPE")
        if keyword_lookups:
            sources.append("NVD keyword search")
        try:
            with NVDClient(
                api_key=settings.nvd_api_key,
                timeout=settings.http_timeout_seconds,
                user_agent=settings.http_user_agent,
            ) as client:
                for index, cpe_name in lookups[:3]:
                    try:
                        candidates = client.fetch_by_cpe(cpe_name)
                    except SourceUnavailableError as exc:
                        warnings.append(str(exc))
                        break
                    for candidate in candidates:
                        pending.append((index, candidate.model_copy(
                            update={
                                "evidence": [
                                    SourceEvidence(
                                        source="NVD CPE applicability",
                                        url=f"https://nvd.nist.gov/vuln/detail/{candidate.cve_id}",
                                        note=(
                                            "Returned by NVD for the supplied CPE. "
                                            "Distribution backports and target applicability "
                                            "still require verification."
                                        ),
                                    )
                                ]
                            }
                        )))
                remaining = max(0, 3 - min(len(lookups), 3))
                for index, keyword in keyword_lookups[:remaining]:
                    try:
                        candidates = client.fetch_by_keyword(keyword, limit=20)
                    except SourceUnavailableError as exc:
                        warnings.append(str(exc))
                        break
                    for candidate in candidates:
                        pending.append((index, candidate.model_copy(
                            update={
                                "confidence": "low",
                                "evidence": [
                                    SourceEvidence(
                                        source="NVD keyword search",
                                        url=f"https://nvd.nist.gov/vuln/detail/{candidate.cve_id}",
                                        note=(
                                            f"Description keyword candidate for '{keyword}'. "
                                            "This is not a product/version applicability match."
                                        ),
                                    )
                                ]
                            }
                        )))
            if len(lookups) > 3:
                warnings.append("NVD CPE lookup was limited to the first 3 CPE values per report.")
            if len(keyword_lookups) > max(0, 3 - min(len(lookups), 3)):
                warnings.append(
                    "NVD keyword search was limited to the remaining 3-query report budget."
                )
        except SourceUnavailableError as exc:
            warnings.append(str(exc))

    all_candidates = [candidate for _, candidate in pending]
    enriched, extra_warnings, extra_sources = _enrich_candidates(all_candidates)
    warnings.extend(extra_warnings)
    sources.extend(extra_sources)

    enriched_by_service: dict[int, dict[str, VulnerabilityCandidate]] = {}
    for (index, _), candidate in zip(pending, enriched, strict=False):
        enriched_by_service.setdefault(index, {})[candidate.cve_id] = candidate

    for index, service in enumerate(services):
        results.append(
            ServiceResearch(
                fingerprint=service,
                candidates=list(enriched_by_service.get(index, {}).values()),
                notes=service_notes.get(index, []),
            )
        )
    return results, warnings, list(dict.fromkeys(sources))
