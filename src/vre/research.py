"""Deterministic CVE enrichment for identifiers extracted from scanner findings."""

from collections.abc import Sequence

from vre.config import settings
from vre.core.exceptions import SourceUnavailableError
from vre.core.models import PoCReference, SourceEvidence, VulnerabilityCandidate
from vre.sources.cisa_kev import CISA_KEV_URL, CISAKEVClient
from vre.sources.github_poc import GitHubPoCClient
from vre.sources.nvd import NVDClient


def research_cves(
    cve_ids: Sequence[str],
) -> tuple[list[VulnerabilityCandidate], list[str], list[str]]:
    """Enrich scanner-reported CVE IDs using NVD and CISA KEV.

    A scanner-reported identifier is not treated as proof that the target is affected.
    """
    identifiers = list(dict.fromkeys(item.upper() for item in cve_ids))
    if not identifiers:
        return [], [], []

    warnings: list[str] = []
    sources_queried: list[str] = []
    nvd_candidates: dict[str, VulnerabilityCandidate] = {}
    kev_entries: dict[str, dict[str, object]] = {}
    poc_references: dict[str, list[PoCReference]] = {}

    sources_queried.append("NVD")
    try:
        with NVDClient(
            api_key=settings.nvd_api_key,
            timeout=settings.http_timeout_seconds,
            user_agent=settings.http_user_agent,
        ) as client:
            nvd_candidates = {
                item.cve_id: item for item in client.fetch_by_ids(identifiers)
            }
    except SourceUnavailableError as exc:
        warnings.append(str(exc))

    sources_queried.append("CISA KEV")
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

    sources_queried.append("GitHub repository search")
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

    candidates: list[VulnerabilityCandidate] = []
    for cve_id in identifiers:
        candidate = nvd_candidates.get(cve_id)
        kev_entry = kev_entries.get(cve_id)
        if candidate is None and kev_entry is None:
            warnings.append(
                f"{cve_id} was present in scanner output but no record was returned by NVD."
            )
            continue
        if candidate is None:
            candidate = VulnerabilityCandidate(
                cve_id=cve_id,
                description=str(kev_entry.get("notes") or ""),
                affected="unknown",
                confidence="unverified",
            )
        references = poc_references.get(cve_id, [])
        if references:
            candidate = candidate.model_copy(
                update={
                    "public_poc": any(
                        item.confidence in {"high", "medium"} for item in references
                    ),
                    "poc_validated": False,
                    "poc_references": references,
                }
            )
        if kev_entry is not None:
            candidate = candidate.model_copy(
                update={
                    "kev": True,
                    "exploitation_status": "known_exploited",
                    "evidence": [
                        *candidate.evidence,
                        SourceEvidence(
                            source="CISA KEV",
                            url=CISA_KEV_URL,
                            note=(
                                "Listed in CISA KEV. This indicates exploitation "
                                "in the wild, not that this specific host is vulnerable."
                            ),
                        ),
                    ],
                }
            )
        candidates.append(candidate)
    return candidates, warnings, sources_queried
