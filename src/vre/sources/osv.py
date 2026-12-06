"""OSV.dev package-version advisory lookup adapter."""

from __future__ import annotations

from typing import Any
from urllib.parse import parse_qsl

import httpx

from vre.cache import get_cached_payload, set_cached_payload
from vre.config import settings
from vre.core.exceptions import SourceUnavailableError
from vre.core.models import ComponentAdvisory, ComponentAffectedPackage, ComponentFingerprint
from vre.correlation.osv_applicability import _component_osv_ecosystem
from vre.sources.http import request_json

OSV_QUERY_URL = "https://api.osv.dev/v1/query"
OSV_WEB_URL = "https://osv.dev/vulnerability"


def _bounded_strings(values: Any, *, limit: int, length: int) -> list[str]:
    if not isinstance(values, list):
        return []
    return [
        item[:length]
        for item in values[:limit]
        if isinstance(item, str) and item.strip()
    ]


def _affected_ranges(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    results: list[str] = []
    for affected in value[:20]:
        if not isinstance(affected, dict):
            continue
        package = affected.get("package")
        package_name = (
            package.get("name", "")
            if isinstance(package, dict)
            else ""
        )
        ranges = affected.get("ranges", [])
        if not isinstance(ranges, list):
            continue
        for version_range in ranges[:10]:
            if not isinstance(version_range, dict):
                continue
            events = version_range.get("events", [])
            if not isinstance(events, list):
                continue
            event_text = []
            for event in events[:30]:
                if not isinstance(event, dict):
                    continue
                for key in ("introduced", "fixed", "last_affected", "limit"):
                    item = event.get(key)
                    if isinstance(item, str):
                        event_text.append(f"{key}={item[:128]}")
            if event_text:
                prefix = f"{package_name}: " if package_name else ""
                results.append(
                    prefix + str(version_range.get("type", "UNKNOWN"))[:32]
                    + " [" + ", ".join(event_text) + "]"
                )
            if len(results) >= 50:
                return results
    return results


def _affected_versions(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    versions: list[str] = []
    for affected in value[:20]:
        if not isinstance(affected, dict):
            continue
        versions.extend(
            _bounded_strings(affected.get("versions"), limit=200, length=256)
        )
        if len(versions) >= 500:
            break
    return list(dict.fromkeys(versions))[:500]


def _affected_packages(value: Any) -> list[ComponentAffectedPackage]:
    """Preserve OSV package identity and range events without retaining unbounded data."""
    if not isinstance(value, list):
        return []
    packages: list[ComponentAffectedPackage] = []
    for affected in value[:20]:
        if not isinstance(affected, dict):
            continue
        package = affected.get("package")
        if not isinstance(package, dict):
            package = {}
        name = package.get("name")
        ecosystem = package.get("ecosystem")
        purl = package.get("purl")
        normalized_ranges: list[dict[str, object]] = []
        raw_ranges = affected.get("ranges")
        if isinstance(raw_ranges, list):
            for version_range in raw_ranges[:10]:
                if not isinstance(version_range, dict):
                    continue
                events: list[dict[str, str]] = []
                raw_events = version_range.get("events")
                if isinstance(raw_events, list):
                    for event in raw_events[:30]:
                        if not isinstance(event, dict):
                            continue
                        normalized_event = {
                            key: item[:128]
                            for key in ("introduced", "fixed", "last_affected", "limit")
                            if isinstance((item := event.get(key)), str)
                        }
                        if normalized_event:
                            events.append(normalized_event)
                normalized_range: dict[str, object] = {"events": events}
                range_type = version_range.get("type")
                repo = version_range.get("repo")
                if isinstance(range_type, str):
                    normalized_range["type"] = range_type[:32]
                if isinstance(repo, str):
                    normalized_range["repo"] = repo[:512]
                if events or "type" in normalized_range or "repo" in normalized_range:
                    normalized_ranges.append(normalized_range)
        versions = _bounded_strings(affected.get("versions"), limit=200, length=256)
        if not any(isinstance(item, str) and item.strip() for item in (name, ecosystem, purl)):
            continue
        packages.append(
            ComponentAffectedPackage(
                ecosystem=ecosystem[:128] if isinstance(ecosystem, str) else None,
                name=name[:512] if isinstance(name, str) else None,
                purl=purl[:2048] if isinstance(purl, str) else None,
                ranges=normalized_ranges,
                versions=versions,
            )
        )
    return packages


def _to_advisory(
    value: Any,
    queried_version: str,
    queried_purl: str | None = None,
) -> ComponentAdvisory | None:
    if not isinstance(value, dict):
        return None
    advisory_id = value.get("id")
    if not isinstance(advisory_id, str) or not advisory_id.strip():
        return None
    references = []
    raw_references = value.get("references", [])
    if not isinstance(raw_references, list):
        raw_references = []
    for reference in raw_references[:30]:
        if not isinstance(reference, dict):
            continue
        url = reference.get("url")
        if isinstance(url, str) and url.startswith(("https://", "http://")):
            references.append(url[:2048])
    canonical_url = f"{OSV_WEB_URL}/{advisory_id}"
    if canonical_url not in references:
        references.insert(0, canonical_url)
    aliases = _bounded_strings(value.get("aliases"), limit=50, length=128)
    return ComponentAdvisory(
        advisory_id=advisory_id[:128],
        aliases=aliases,
        summary=(
            value.get("summary", "")[:1000]
            if isinstance(value.get("summary"), str)
            else ""
        ),
        details=(
            value.get("details", "")[:8000]
            if isinstance(value.get("details"), str)
            else ""
        ),
        published=(
            value["published"][:128] if isinstance(value.get("published"), str) else None
        ),
        modified=(
            value["modified"][:128] if isinstance(value.get("modified"), str) else None
        ),
        references=list(dict.fromkeys(references))[:30],
        affected_ranges=_affected_ranges(value.get("affected")),
        affected_versions=_affected_versions(value.get("affected")),
        affected_packages=_affected_packages(value.get("affected")),
        queried_purl=queried_purl[:2048] if isinstance(queried_purl, str) else None,
        queried_version=queried_version[:256],
    )


class OSVClient:
    """Query OSV.dev for advisories affecting a specific package URL/version."""

    def __init__(
        self,
        timeout: float = 20.0,
        user_agent: str = "AutomatedPenetrationTestingToolkit/0.1",
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._client = httpx.Client(
            headers={
                "User-Agent": user_agent,
                "Content-Type": "application/json",
            },
            timeout=timeout,
            transport=transport,
        )

    def fetch_by_purl(
        self,
        purl: str,
        version: str | None = None,
        *,
        ecosystem: str | None = None,
    ) -> list[ComponentAdvisory]:
        """Query a versioned PURL without duplicating version in the request."""
        normalized = purl.strip()
        if not normalized.startswith("pkg:") or len(normalized) > 2048:
            raise ValueError("OSV lookup requires a valid bounded package URL.")
        path_and_suffix = normalized[4:]
        path = path_and_suffix.split("?", 1)[0].split("#", 1)[0]
        final_segment = path.rsplit("/", 1)[-1]
        purl_has_version = "@" in final_segment
        if purl_has_version and version:
            raise ValueError("Do not provide a separate version with a versioned PURL.")
        queried_version = (
            final_segment.rsplit("@", 1)[1]
            if purl_has_version
            else (version or "")
        )
        if not queried_version:
            raise ValueError("OSV lookup requires an exact component version.")

        purl_type = path.split("/", 1)[0].casefold()
        if purl_type == "rpm":
            query_parts = normalized[4:].split("?", 1)
            qualifiers = (
                dict(parse_qsl(query_parts[1].split("#", 1)[0], keep_blank_values=True))
                if len(query_parts) == 2
                else {}
            )
            raw_epoch = qualifiers.get("epoch", "0")
            if not raw_epoch.isdigit() or ":" in queried_version:
                raise ValueError("RPM PURL epoch must be a non-negative integer.")
            if int(raw_epoch) > 0:
                queried_version = f"{int(raw_epoch)}:{queried_version}"
        if purl_type in {"deb", "apk", "rpm"}:
            query_parts = normalized[4:].split("?", 1)
            qualifiers = (
                dict(parse_qsl(query_parts[1].split("#", 1)[0], keep_blank_values=True))
                if len(query_parts) == 2
                else {}
            )
            distro = qualifiers.get("distro", "").casefold()
            package_name = final_segment.rsplit("@", 1)[0]
            if not package_name or "/" not in path:
                raise ValueError("Distro PURL must identify a package name.")
            if purl_type == "deb":
                if distro.startswith("debian-"):
                    resolved_ecosystem = "Debian"
                elif distro.startswith("ubuntu-"):
                    resolved_ecosystem = "Ubuntu"
                else:
                    raise ValueError(
                        "Debian-family OSV lookup requires a recognized distro qualifier "
                        "(debian-* or ubuntu-*)."
                    )
            else:
                probe = ComponentFingerprint(
                    name=package_name,
                    version=queried_version,
                    purl=normalized,
                    ecosystem=ecosystem,
                    source_format="cyclonedx",
                )
                resolved_ecosystem = _component_osv_ecosystem(probe)
                if resolved_ecosystem is None:
                    raise ValueError(
                        "Distro OSV lookup requires supported, non-conflicting "
                        "release/product ecosystem metadata."
                    )
            payload: dict[str, Any] = {
                "package": {"name": package_name, "ecosystem": resolved_ecosystem},
                "version": queried_version,
            }
            cache_key = (
                f"osv:distro:{resolved_ecosystem}:{package_name}@{queried_version}:"
                f"{distro or 'explicit'}"
            )
        else:
            payload = {"package": {"purl": normalized}}
            if not purl_has_version:
                payload["version"] = version
            cache_key = "osv:purl:" + normalized
            if not purl_has_version:
                cache_key += "@" + str(version)
        cached = get_cached_payload(cache_key)
        if isinstance(cached, dict):
            response_payload = cached
        else:
            response_payload = request_json(
                self._client,
                OSV_QUERY_URL,
                source="OSV",
                method="POST",
                json_body=payload,
            )
            set_cached_payload(
                cache_key,
                response_payload,
                settings.osv_cache_ttl_seconds,
            )
        vulnerabilities = response_payload.get("vulns", [])
        if not isinstance(vulnerabilities, list):
            raise SourceUnavailableError("OSV returned an invalid vulnerabilities list.")
        advisories = [
            advisory
            for item in vulnerabilities[:1000]
            if (advisory := _to_advisory(item, queried_version, normalized)) is not None
        ]
        return advisories

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> OSVClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
