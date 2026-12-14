"""Red Hat CSAF VEX package and product-stream applicability evaluation."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal
from urllib.parse import parse_qsl, unquote

from vre.core.models import ComponentFingerprint
from vre.correlation.cpe import parse_cpe23, to_cpe23
from vre.correlation.osv_applicability import _rpm_evr_compare
from vre.sources.redhat_csaf import RedHatVexStatus


@dataclass(frozen=True, slots=True)
class RpmPurl:
    namespace: str
    name: str
    version: str | None
    qualifiers: dict[str, str]


@dataclass(frozen=True, slots=True)
class RedHatApplicability:
    applicability: Literal["affected", "not_affected", "unknown"]
    reason: str


def _parse_rpm_purl(value: str | None) -> RpmPurl | None:
    if not isinstance(value, str) or not value.startswith("pkg:"):
        return None
    package, separator, query = value[4:].partition("?")
    package = package.split("#", 1)[0]
    parts = package.split("/")
    if len(parts) != 3 or parts[0].casefold() != "rpm":
        return None
    segment = parts[2]
    name, version_separator, version = segment.rpartition("@")
    if not version_separator:
        name, version = segment, None
    if not parts[1] or not name or (version_separator and not version):
        return None
    try:
        pairs = parse_qsl(
            query.split("#", 1)[0] if separator else "",
            keep_blank_values=True,
            strict_parsing=True,
            encoding="utf-8",
            errors="strict",
        )
    except (ValueError, UnicodeDecodeError):
        return None
    qualifiers: dict[str, str] = {}
    for key, item in pairs:
        normalized = key.casefold()
        if not normalized or normalized in qualifiers:
            return None
        qualifiers[normalized] = item
    return RpmPurl(parts[1].casefold(), unquote(name), version, qualifiers)


def _product_stream_matches(vex_cpe: str | None, component: ComponentFingerprint) -> bool:
    if vex_cpe is None:
        return False
    expected = to_cpe23(vex_cpe)
    expected_parts = parse_cpe23(expected) if expected else None
    if expected_parts is None:
        return False
    for raw in component.cpe:
        normalized = to_cpe23(raw)
        actual_parts = parse_cpe23(normalized) if normalized else None
        if actual_parts is None:
            continue
        # Red Hat's scanner guidance scopes the product by CPE part/vendor/product/version;
        # channel and edition attributes are not required to be textually identical.
        if tuple(item.casefold() for item in actual_parts[:4]) == tuple(
            item.casefold() for item in expected_parts[:4]
        ):
            return True
    return False


def _installed_evr(component: ComponentFingerprint, purl: RpmPurl) -> str | None:
    if purl.version is not None and component.version and purl.version != component.version:
        return None
    version = purl.version or component.version
    if not version:
        return None
    epoch = purl.qualifiers.get("epoch", "0")
    if not epoch.isdigit():
        return None
    return f"{epoch}:{version}"


def _fixed_evr(purl: RpmPurl) -> str | None:
    if purl.version is None:
        return None
    epoch = purl.qualifiers.get("epoch", "0")
    if not epoch.isdigit():
        return None
    return f"{epoch}:{purl.version}"


def redhat_vex_status_matches_component(
    component: ComponentFingerprint,
    status: RedHatVexStatus,
) -> bool:
    """Return whether package identity and product stream are sufficiently bound."""
    local = _parse_rpm_purl(component.purl)
    vendor = _parse_rpm_purl(status.component_purl)
    if (
        local is None
        or vendor is None
        or local.namespace != "redhat"
        or vendor.namespace != "redhat"
        or local.name != vendor.name
        or not _product_stream_matches(status.product_cpe, component)
    ):
        return False
    vendor_arch = vendor.qualifiers.get("arch")
    local_arch = local.qualifiers.get("arch")
    if vendor_arch is not None and (
        local_arch is None or vendor_arch.casefold() != local_arch.casefold()
    ):
        return False
    if vendor_arch is None and local_arch == "src":
        return False
    vendor_distro = vendor.qualifiers.get("distro")
    local_distro = local.qualifiers.get("distro")
    if vendor_distro is not None and (
        local_distro is None or vendor_distro.casefold() != local_distro.casefold()
    ):
        return False
    for key in ("rpmmod",):
        vendor_value = vendor.qualifiers.get(key)
        if vendor_value is not None and (
            local.qualifiers.get(key, "").casefold() != vendor_value.casefold()
        ):
            return False
    return True


def evaluate_redhat_vex_status(
    component: ComponentFingerprint,
    status: RedHatVexStatus,
) -> RedHatApplicability:
    """Evaluate one vendor status against an RPM SBOM component; unknown is fail-closed."""
    if not redhat_vex_status_matches_component(component, status):
        return RedHatApplicability(
            "unknown",
            "RPM package identity, architecture, or Red Hat product stream is "
            "not sufficiently matched.",
        )
    local = _parse_rpm_purl(component.purl)
    vendor = _parse_rpm_purl(status.component_purl)
    assert local is not None and vendor is not None

    if status.status == "under_investigation":
        return RedHatApplicability(
            "unknown", "Red Hat marks this product component under investigation."
        )
    if status.status in {"known_affected", "known_not_affected"}:
        if vendor.version is not None:
            installed = _installed_evr(component, local)
            asserted = _fixed_evr(vendor)
            if installed is None or asserted is None:
                return RedHatApplicability(
                    "unknown",
                    "Versioned vendor status cannot be compared to the installed RPM EVR.",
                )
            comparison = _rpm_evr_compare(installed, asserted)
            if comparison is None or comparison != 0:
                return RedHatApplicability(
                    "unknown",
                    "Versioned vendor status applies only to an exact RPM EVR match.",
                )
        result = "affected" if status.status == "known_affected" else "not_affected"
        return RedHatApplicability(
            result,
            "Red Hat explicitly reports "
            f"{status.status} for the matched product/component relationship.",
        )
    if status.status == "fixed":
        installed = _installed_evr(component, local)
        fixed = _fixed_evr(vendor)
        if installed is None or fixed is None:
            return RedHatApplicability(
                "unknown", "Fixed status requires comparable installed and fixed RPM EVRs."
            )
        comparison = _rpm_evr_compare(installed, fixed)
        if comparison is None:
            return RedHatApplicability("unknown", "RPM EVR comparison is unsupported or ambiguous.")
        if comparison < 0:
            return RedHatApplicability(
                "affected",
                "Installed RPM EVR is older than the Red Hat fixed-build threshold.",
            )
        return RedHatApplicability(
            "not_affected",
            "Installed RPM EVR is equal to or newer than the Red Hat fixed-build threshold.",
        )
    return RedHatApplicability("unknown", "Unsupported Red Hat VEX status.")

def evaluate_redhat_vex_statuses(
    component: ComponentFingerprint,
    statuses: tuple[RedHatVexStatus, ...] | list[RedHatVexStatus],
) -> list[tuple[RedHatVexStatus, RedHatApplicability]]:
    """Evaluate all matching streams and fail closed when their outcomes disagree."""
    evaluated = [
        (status, evaluate_redhat_vex_status(component, status))
        for status in statuses
        if redhat_vex_status_matches_component(component, status)
    ]
    outcomes = {result.applicability for _, result in evaluated}
    if len(outcomes) > 1:
        ambiguous = RedHatApplicability(
            "unknown",
            "Matching Red Hat product streams produce conflicting package "
            "applicability outcomes; stream identity is ambiguous.",
        )
        return [(status, ambiguous) for status, _ in evaluated]
    return evaluated
