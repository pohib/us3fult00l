"""Deterministic comparison of two stored research reports."""

from __future__ import annotations

from typing import Any

from vre.core.models import Finding, ResearchReport, ServiceFingerprint, VulnerabilityCandidate


def _service_key(item: ServiceFingerprint) -> str:
    return f"{item.host}|{item.port}|{item.protocol.lower()}"


def _finding_key(item: Finding) -> str:
    stable_id = item.finding_id or item.template_id or item.matcher_name
    location = item.matched_at or item.host or ""
    return "|".join((item.source.lower(), stable_id or item.title.lower(), location))


def _candidate_key(item: VulnerabilityCandidate) -> str:
    return item.cve_id.upper()


def _dump(item: Any) -> dict[str, Any]:
    return item.model_dump(mode="json")


def _compare_collection(before: list[Any], after: list[Any], key_fn: Any) -> dict[str, list[dict[str, Any]]]:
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


def compare_reports(before: ResearchReport, after: ResearchReport) -> dict[str, Any]:
    """Compare normalized assets, scanner findings, and CVE candidates."""
    old_services = [item.fingerprint for item in before.services]
    new_services = [item.fingerprint for item in after.services]
    old_candidates = [
        candidate for service in before.services for candidate in service.candidates
    ] + before.vulnerabilities
    new_candidates = [
        candidate for service in after.services for candidate in service.candidates
    ] + after.vulnerabilities
    return {
        "before": {"generated_at": before.generated_at, "parser": before.parser},
        "after": {"generated_at": after.generated_at, "parser": after.parser},
        "services": _compare_collection(old_services, new_services, _service_key),
        "findings": _compare_collection(before.findings, after.findings, _finding_key),
        "vulnerabilities": _compare_collection(
            old_candidates, new_candidates, _candidate_key
        ),
    }
