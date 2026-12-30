"""NVD CVE API 2.0 client."""

from collections.abc import Sequence
from typing import Any

import httpx

from vre.cache import get_cached_payload, set_cached_payload
from vre.config import settings
from vre.core.exceptions import SourceUnavailableError
from vre.core.models import PoCReference, SourceEvidence, VulnerabilityCandidate
from vre.correlation.cpe import collect_cpe_match_results, evaluate_nvd_configurations
from vre.sources.http import request_json

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_WEB_URL = "https://nvd.nist.gov/vuln/detail"


class NVDClient:
    """Fetch CVE records by explicit identifiers; never treats keyword matches as proof."""

    def __init__(
        self,
        api_key: str = "",
        timeout: float = 20.0,
        user_agent: str = "AutomatedPenetrationTestingToolkit/0.1",
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        headers = {"User-Agent": user_agent}
        if api_key:
            headers["apiKey"] = api_key
        self._minimum_interval = (
            settings.nvd_api_key_min_interval_seconds
            if api_key
            else settings.nvd_min_interval_seconds
        )
        self._client = httpx.Client(
            headers=headers,
            timeout=timeout,
            transport=transport,
        )

    def _get_payload(self, cache_key: str, params: dict[str, str], ttl: int) -> dict[str, Any]:
        cached = get_cached_payload(cache_key)
        if isinstance(cached, dict):
            return cached
        payload = request_json(
            self._client,
            NVD_API_URL,
            params=params,
            source="NVD",
            min_interval_seconds=self._minimum_interval,
        )
        if isinstance(payload, dict):
            set_cached_payload(cache_key, payload, ttl)
            return payload
        raise SourceUnavailableError("NVD returned an unexpected JSON response.")

    def fetch_by_ids(self, cve_ids: Sequence[str]) -> list[VulnerabilityCandidate]:
        identifiers = list(dict.fromkeys(item.upper() for item in cve_ids))
        if not identifiers:
            return []
        candidates: list[VulnerabilityCandidate] = []
        for offset in range(0, len(identifiers), 100):
            batch = identifiers[offset : offset + 100]
            cache_key = "nvd:ids:" + ",".join(sorted(batch))
            payload = self._get_payload(
                cache_key,
                {"cveIds": ",".join(batch)},
                settings.nvd_cache_ttl_seconds,
            )
            for item in payload.get("vulnerabilities", []):
                cve = item.get("cve", {})
                candidate = self._to_candidate(cve)
                if candidate is not None:
                    candidates.append(candidate)
        return candidates

    def fetch_by_keyword(self, keyword: str, limit: int = 20) -> list[VulnerabilityCandidate]:
        """Search CVE descriptions by product/version; results are research leads only."""
        query = " ".join(keyword.split())[:200]
        if not query:
            return []
        payload = self._get_payload(
            "nvd:keyword:" + query.casefold() + ":" + str(min(max(limit, 1), 50)),
            {"keywordSearch": query, "resultsPerPage": str(min(max(limit, 1), 50))},
            settings.nvd_cache_ttl_seconds,
        )
        candidates = []
        for item in payload.get("vulnerabilities", []):
            candidate = self._to_candidate(item.get("cve", {}))
            if candidate is not None:
                candidates.append(candidate)
        return candidates

    def fetch_by_cpe(self, cpe_name: str) -> list[VulnerabilityCandidate]:
        """Find CVEs whose NVD applicability criteria match a specific CPE."""
        payload = self._get_payload(
            "nvd:cpe:" + cpe_name,
            {"cpeName": cpe_name, "isVulnerable": "true"},
            settings.nvd_cache_ttl_seconds,
        )
        candidates = []
        for item in payload.get("vulnerabilities", []):
            cve = item.get("cve", {})
            candidate = self._to_candidate(cve)
            if candidate is not None:
                configurations = cve.get("configurations", [])
                matches = collect_cpe_match_results(configurations, cpe_name)
                configuration_result = evaluate_nvd_configurations(
                    configurations,
                    [cpe_name],
                    inventory_complete=False,
                )
                matched = [
                    f"{criteria} (vulnerable={vulnerable}, result={result})"
                    for criteria, vulnerable, result in matches
                ]
                evidence_note = (
                    "NVD configuration-tree evaluation against the supplied CPE "
                    f"returned {configuration_result!r}. "
                    "The supplied data is a service-level CPE, not a complete host "
                    "inventory; unmatched sibling criteria therefore remain unknown. "
                    "Individual criterion observations: "
                    + ("; ".join(matched) if matched else "none")
                    + ". Host applicability is not assigned from this partial inventory."
                )
                candidate = candidate.model_copy(
                    update={
                        "evidence": [
                            *candidate.evidence,
                            SourceEvidence(
                                source="NVD CPE configuration evaluation",
                                url=f"{NVD_WEB_URL}/{candidate.cve_id}",
                                note=evidence_note,
                            ),
                        ]
                    }
                )
                candidates.append(candidate)
        return candidates

    @staticmethod
    def _to_candidate(cve: dict[str, Any]) -> VulnerabilityCandidate | None:
        cve_id = cve.get("id")
        if not isinstance(cve_id, str):
            return None
        descriptions = cve.get("descriptions", [])
        description = next(
            (
                item.get("value", "")
                for item in descriptions
                if item.get("lang") == "en"
            ),
            "",
        )
        score = None
        cvss_version = None
        cvss_vector = None
        severity = None
        metrics = cve.get("metrics", {})
        metric_versions = {
            "cvssMetricV40": "4.0",
            "cvssMetricV31": "3.1",
            "cvssMetricV30": "3.0",
            "cvssMetricV2": "2.0",
        }
        for metric_name, version in metric_versions.items():
            metric_rows = metrics.get(metric_name, [])
            if not metric_rows:
                continue
            cvss = metric_rows[0].get("cvssData", {})
            score = cvss.get("baseScore")
            cvss_version = cvss.get("version") or version
            cvss_vector = cvss.get("vectorString")
            severity = cvss.get("baseSeverity") or metric_rows[0].get("baseSeverity")
            break
        page_url = f"{NVD_WEB_URL}/{cve_id}"
        poc_references = []
        for reference in cve.get("references", []):
            if not isinstance(reference, dict) or not isinstance(reference.get("url"), str):
                continue
            tags = reference.get("tags", [])
            if "Exploit" not in tags:
                continue
            poc_references.append(
                PoCReference(
                    source="NVD reference",
                    url=reference["url"],
                    title=f"{cve_id} — NVD tagged Exploit",
                    confidence="medium",
                    validated=False,
                )
            )
        return VulnerabilityCandidate(
            cve_id=cve_id,
            description=description,
            published=cve.get("published"),
            last_modified=cve.get("lastModified"),
            cvss_score=score,
            cvss_version=cvss_version,
            cvss_vector=cvss_vector,
            severity=str(severity).lower() if severity else None,
            affected="unknown",
            confidence="unverified",
            public_poc=bool(poc_references),
            poc_references=poc_references,
            nvd_configurations=[
                item for item in cve.get("configurations", [])
                if isinstance(item, dict)
            ] if isinstance(cve.get("configurations", []), list) else [],
            evidence=[
                SourceEvidence(
                    source="NVD",
                    url=page_url,
                    note=(
                        "CVE record retrieved by exact CVE identifier; "
                        "host applicability is not established."
                    ),
                )
            ],
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "NVDClient":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
