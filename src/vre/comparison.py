"""Deterministic comparison of two stored research reports."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from vre.core.models import (
    ComponentFingerprint,
    ComponentResearch,
    Finding,
    HostFingerprint,
    ResearchReport,
    ServiceFingerprint,
    VulnerabilityCandidate,
)


@dataclass(frozen=True)
class _CandidateRecord:
    asset: str | None
    candidate: VulnerabilityCandidate


def _service_key(item: ServiceFingerprint) -> str:
    return f"{item.host}|{item.port}|{item.protocol.lower()}"


def _host_key(item: HostFingerprint) -> str:
    return item.address


def _component_key(item: ComponentFingerprint) -> str:
    """Prefer ecosystem-native identifiers when comparing SBOM inventory."""
    if item.purl:
        package_url = item.purl.split("@", 1)[0]
        return "purl:" + package_url.casefold()
    if item.cpe:
        return "cpe:" + "|".join(sorted(value.casefold() for value in item.cpe))
    if item.spdx_id:
        return "spdx:" + item.spdx_id
    if item.bom_ref:
        return "bom-ref:" + item.bom_ref
    return "|".join((item.name.casefold(), item.version or "", item.supplier or ""))


def _component_research_key(item: ComponentResearch) -> str:
    return _component_key(item.component)


def _finding_key(item: Finding) -> str:
    stable_id = item.finding_id or item.template_id or item.matcher_name
    location = item.matched_at or item.host or ""
    return "|".join((item.source.lower(), stable_id or item.title.lower(), location))


def _candidate_key(item: _CandidateRecord) -> str:
    return f"{item.asset or 'report'}|{item.candidate.cve_id.upper()}"


def _dump(item: Any) -> dict[str, Any]:
    if isinstance(item, _CandidateRecord):
        return {
            "asset": item.asset,
            **item.candidate.model_dump(mode="json"),
        }
    return item.model_dump(mode="json")


def _compare_collection(
    before: list[Any],
    after: list[Any],
    key_fn: Callable[[Any], str],
) -> dict[str, Any]:
    old = {key_fn(item): item for item in before}
    new = {key_fn(item): item for item in after}
    added = [_dump(new[key]) for key in sorted(new.keys() - old.keys())]
    removed = [_dump(old[key]) for key in sorted(old.keys() - new.keys())]
    changed = [
        {"before": _dump(old[key]), "after": _dump(new[key])}
        for key in sorted(old.keys() & new.keys())
        if _dump(old[key]) != _dump(new[key])
    ]
    unchanged = len(old.keys() & new.keys()) - len(changed)
    return {
        "added": added,
        "removed": removed,
        "changed": changed,
        "unchanged": unchanged,
    }


def _candidate_records(report: ResearchReport) -> list[_CandidateRecord]:
    records = [
        _CandidateRecord(
            asset=(
                f"{service.fingerprint.host}:{service.fingerprint.port}/"
                f"{service.fingerprint.protocol.lower()}"
            ),
            candidate=candidate,
        )
        for service in report.services
        for candidate in service.candidates
    ]
    records.extend(
        _CandidateRecord(asset=None, candidate=candidate)
        for candidate in report.vulnerabilities
    )
    return records


def compare_reports(before: ResearchReport, after: ResearchReport) -> dict[str, Any]:
    """Compare normalized assets, scanner findings, and CVE candidates."""
    old_services = [item.fingerprint for item in before.services]
    new_services = [item.fingerprint for item in after.services]
    return {
        "before": {"generated_at": before.generated_at, "parser": before.parser},
        "after": {"generated_at": after.generated_at, "parser": after.parser},
        "hosts": _compare_collection(before.hosts, after.hosts, _host_key),
        "services": _compare_collection(old_services, new_services, _service_key),
        "findings": _compare_collection(before.findings, after.findings, _finding_key),
        "components": _compare_collection(
            before.components, after.components, _component_key
        ),
        "component_research": _compare_collection(
            before.component_research,
            after.component_research,
            _component_research_key,
        ),
        "vulnerabilities": _compare_collection(
            _candidate_records(before),
            _candidate_records(after),
            _candidate_key,
        ),
    }
