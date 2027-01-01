"""Deterministic, non-executing diagnostic PoC source generation."""

from __future__ import annotations

import json
import re
from typing import Literal

DiagnosticTemplate = Literal[
    "http_status", "http_header", "http_body_marker", "http_reflected_marker",
    "http_security_headers", "http_cookie_flags", "http_cors_origin"
]
GENERATOR_ID = "aptt-diagnostic-http"
GENERATOR_VERSION = "1.2.0"


def _numeric_version(value: object) -> tuple[int, ...] | None:
    """Parse conservative dotted numeric versions; never guess vendor syntax."""
    if not isinstance(value, str):
        return None
    normalized = value.strip()
    if normalized[:1].lower() == "v":
        normalized = normalized[1:]
    if not normalized or re.fullmatch(r"\d+(?:\.\d+)*", normalized) is None:
        return None
    return tuple(int(part) for part in normalized.split("."))


def _compare_versions(left: tuple[int, ...], right: tuple[int, ...]) -> int:
    width = max(len(left), len(right))
    padded_left = left + (0,) * (width - len(left))
    padded_right = right + (0,) * (width - len(right))
    return (padded_left > padded_right) - (padded_left < padded_right)


def assess_cve_applicability(
    *,
    candidate: dict[str, object],
    observed_component: dict[str, object],
) -> dict[str, object]:
    """Conservatively compare a product/version with structured advisory ranges."""
    required = ("vendor", "product", "version")
    observed = {key: observed_component.get(key) for key in required}
    missing = [
        key
        for key, value in observed.items()
        if not isinstance(value, str) or not value.strip()
    ]
    if missing:
        return {
            "status": "unknown",
            "reason": "observed_component_incomplete",
            "missing_fields": missing,
        }
    products = candidate.get("affected_products")
    if not isinstance(products, list) or not products:
        return {
            "status": "unknown",
            "reason": "advisory_has_no_structured_affected_ranges",
        }
    vendor = str(observed["vendor"]).strip().casefold()
    product = str(observed["product"]).strip().casefold()
    version = _numeric_version(observed["version"])
    if version is None:
        return {
            "status": "unknown",
            "reason": "unsupported_observed_version_syntax",
        }

    matching = []
    platform_missing = False
    malformed_product_records = 0
    for item in products:
        if not isinstance(item, dict):
            malformed_product_records += 1
            continue
        item_vendor = item.get("vendor")
        item_product = item.get("product")
        if not isinstance(item_vendor, str) or not isinstance(item_product, str):
            malformed_product_records += 1
            continue
        if (
            item_vendor.strip().casefold() != vendor
            or item_product.strip().casefold() != product
        ):
            continue
        platform = item.get("platform")
        observed_platform = observed_component.get("platform")
        if isinstance(platform, str) and platform.strip():
            if not isinstance(observed_platform, str) or not observed_platform.strip():
                platform_missing = True
                continue
            if platform.strip().casefold() != observed_platform.strip().casefold():
                continue
        matching.append(item)

    if not matching and platform_missing:
        return {
            "status": "unknown",
            "reason": "observed_platform_missing",
            "observed_component": observed,
        }
    if not matching and malformed_product_records:
        return {
            "status": "unknown",
            "reason": "advisory_product_identity_is_incomplete",
            "malformed_product_records": malformed_product_records,
            "observed_component": observed,
        }
    if not matching:
        return {
            "status": "not_affected",
            "reason": "vendor_product_or_platform_not_in_advisory",
            "observed_component": observed,
        }

    range_results = []
    uncomparable_ranges = 0
    for item in matching:
        ranges = item.get("versions")
        if not isinstance(ranges, list) or not ranges:
            uncomparable_ranges += 1
            continue
        for version_range in ranges:
            if not isinstance(version_range, dict):
                uncomparable_ranges += 1
                continue
            introduced_raw = version_range.get("introduced")
            fixed_raw = version_range.get("fixed")
            last_raw = version_range.get("last_affected")
            if fixed_raw is not None and last_raw is not None:
                uncomparable_ranges += 1
                continue
            introduced = (
                _numeric_version(introduced_raw)
                if introduced_raw is not None
                else (0,)
            )
            fixed = _numeric_version(fixed_raw) if fixed_raw is not None else None
            last = _numeric_version(last_raw) if last_raw is not None else None
            if (
                introduced is None
                or (fixed_raw is not None and fixed is None)
                or (last_raw is not None and last is None)
            ):
                uncomparable_ranges += 1
                continue
            lower_ok = _compare_versions(version, introduced) >= 0
            if fixed is not None:
                upper_ok = _compare_versions(version, fixed) < 0
            elif last is not None:
                upper_ok = _compare_versions(version, last) <= 0
            else:
                upper_ok = True
            range_results.append(
                {
                    "status": "affected" if lower_ok and upper_ok else "outside_range",
                    "introduced": introduced_raw or "0",
                    "fixed": fixed_raw,
                    "last_affected": last_raw,
                }
            )

    if not range_results or (
        uncomparable_ranges
        and not any(item["status"] == "affected" for item in range_results)
    ):
        return {
            "status": "unknown",
            "reason": (
                "matching_product_has_no_comparable_version_range"
                if not range_results
                else "advisory_contains_uncomparable_version_ranges"
            ),
            "uncomparable_ranges": uncomparable_ranges,
            "matching_ranges": range_results,
            "observed_component": observed,
        }
    status = (
        "affected"
        if any(item["status"] == "affected" for item in range_results)
        else "not_affected"
    )
    return {
        "status": status,
        "reason": (
            "version_within_advisory_range"
            if status == "affected"
            else "version_outside_all_advisory_ranges"
        ),
        "observed_component": observed,
        "matching_ranges": range_results,
    }


def build_diagnostic_poc_source(
    *,
    template: DiagnosticTemplate,
    timeout_seconds: int = 10,
    expected_status: int = 200,
    header_name: str | None = None,
    header_value: str | None = None,
    body_marker: str | None = None,
    parameter_name: str | None = None,
    reflection_marker: str | None = None,
    cwe_ids: list[str] | None = None,
) -> dict[str, object]:
    """Build a bounded HTTP GET diagnostic; this function never contacts a target."""
    if template not in {
        "http_status", "http_header", "http_body_marker", "http_reflected_marker",
        "http_security_headers", "http_cookie_flags", "http_cors_origin"
    }:
        raise ValueError("Unsupported diagnostic PoC template.")
    if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, int):
        raise ValueError("Timeout must be a positive integer.")
    if timeout_seconds < 1:
        raise ValueError("Timeout must be a positive integer.")
    if isinstance(expected_status, bool) or not isinstance(expected_status, int):
        raise ValueError("Expected HTTP status must be an integer from 100 to 599.")
    if not 100 <= expected_status <= 599:
        raise ValueError("Expected HTTP status must be an integer from 100 to 599.")

    normalized_header = (header_name or "").strip()
    normalized_header_value = (header_value or "").strip()
    normalized_marker = body_marker or ""
    normalized_parameter = (parameter_name or "").strip()
    normalized_reflection_marker = reflection_marker or "APTT_REFLECT_<tag>_END"
    normalized_cwe_ids = [item.strip().upper() for item in (cwe_ids or []) if item.strip()]
    if template == "http_header":
        if not re.fullmatch(r"[A-Za-z0-9!#$%&'*+.^_|~-]{1,128}", normalized_header):
            raise ValueError("HTTP header template requires a valid header name.")
        if not normalized_header_value or len(normalized_header_value) > 512:
            raise ValueError("HTTP header template requires a value of 1 to 512 characters.")
        if "\r" in normalized_header_value or "\n" in normalized_header_value:
            raise ValueError("HTTP header value cannot contain line breaks.")
    if template == "http_body_marker":
        if not normalized_marker or len(normalized_marker) > 256:
            raise ValueError("Body marker template requires 1 to 256 characters.")
    if "\r" in normalized_marker or "\n" in normalized_marker:
        raise ValueError("Body marker cannot contain line breaks.")
    if template == "http_reflected_marker":
        if "CWE-79" not in normalized_cwe_ids:
            raise ValueError("HTTP reflected-marker diagnostics require CWE-79 context.")
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", normalized_parameter):
            raise ValueError("Reflected-marker template requires a valid query parameter name.")
        if (
            not 8 <= len(normalized_reflection_marker) <= 128
            or any(ord(char) < 32 for char in normalized_reflection_marker)
            or not any(char in normalized_reflection_marker for char in '<>"\'&')
        ):
            raise ValueError(
                "Reflection marker must be 8 to 128 characters and contain "
                "an HTML-sensitive character."
            )

    required_cwe = {
        "http_security_headers": {"CWE-693"},
        "http_cookie_flags": {"CWE-614", "CWE-1004"},
        "http_cors_origin": {"CWE-942"},
    }.get(template, set())
    if required_cwe and not required_cwe.intersection(normalized_cwe_ids):
        raise ValueError(
            f"{template} requires one of these CWE identifiers: "
            + ", ".join(sorted(required_cwe))
        )

    expected = {
        "http_status": {"status": expected_status},
        "http_header": {"name": normalized_header, "value": normalized_header_value},
        "http_body_marker": {"marker": normalized_marker},
        "http_reflected_marker": {
            "parameter": normalized_parameter,
            "marker": normalized_reflection_marker,
        },
        "http_security_headers": {},
        "http_cookie_flags": {},
        "http_cors_origin": {"origin": "https://aptt.invalid"},
    }[template]
    encoded_expected = json.dumps(json.dumps(expected, ensure_ascii=False))
    source = '''"""Generated by APTT aptt-diagnostic-http 1.2.0.
Diagnostic only: one HTTP GET, no request body or credentials; redirects are not followed.
The operator must supply an explicitly authorized target URL at runtime.
"""
from __future__ import annotations

import argparse
import html
import json
from http.cookies import CookieError, SimpleCookie
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

TIMEOUT_SECONDS = __TIMEOUT__
TEMPLATE = __TEMPLATE__
EXPECTED = json.loads(__EXPECTED__)


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def main() -> int:
    parser = argparse.ArgumentParser(description="APTT generated HTTP diagnostic")
    parser.add_argument("--url", required=True, help="Authorized HTTP(S) target URL")
    args = parser.parse_args()
    parsed = urlsplit(args.url)
    if len(args.url) > 4096:
        parser.error("URL must not exceed 4096 characters")
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        parser.error("URL must use http:// or https:// and include a hostname")
    if parsed.username is not None or parsed.password is not None:
        parser.error("Credentials in target URLs are not accepted")
    if parsed.fragment:
        parser.error("URL fragments are not sent to HTTP servers")

    request_url = args.url
    if TEMPLATE == "http_reflected_marker":
        query = [
            (key, value)
            for key, value in parse_qsl(parsed.query, keep_blank_values=True)
            if key != EXPECTED["parameter"]
        ]
        query.append((EXPECTED["parameter"], EXPECTED["marker"]))
        request_url = urlunsplit((
            parsed.scheme, parsed.netloc, parsed.path, urlencode(query), ""
        ))
    request_headers = {"User-Agent": "APTT-Diagnostic-PoC/1.0"}
    if TEMPLATE == "http_cors_origin":
        request_headers["Origin"] = EXPECTED["origin"]
    request = Request(request_url, headers=request_headers, method="GET")
    opener = build_opener(_NoRedirect())
    try:
        try:
            response = opener.open(request, timeout=TIMEOUT_SECONDS)
        except HTTPError as error:
            response = error
        with response:
            status = int(response.code)
            headers = {key.lower(): value for key, value in response.headers.items()}
            set_cookie_headers = response.headers.get_all("Set-Cookie", [])
            body = response.read()
    except (URLError, TimeoutError, OSError, ValueError) as error:
        print(json.dumps({"signal": "error", "error": str(error)}))
        return 2

    matched = False
    signal = "not_matched"
    if TEMPLATE == "http_status":
        matched = status == EXPECTED["status"]
        signal = "matched" if matched else "not_matched"
    elif TEMPLATE == "http_header":
        actual = headers.get(EXPECTED["name"].lower())
        matched = actual == EXPECTED["value"]
        signal = "matched" if matched else "not_matched"
    elif TEMPLATE == "http_body_marker":
        matched = EXPECTED["marker"].encode("utf-8") in body
        signal = "matched" if matched else "not_matched"
    elif TEMPLATE == "http_reflected_marker":
        marker = EXPECTED["marker"]
        if marker.encode("utf-8") in body:
            matched = True
            signal = "raw_reflection_observed"
        elif html.escape(marker, quote=True).encode("utf-8") in body:
            signal = "escaped_reflection_observed"
        else:
            signal = "not_reflected"
    elif TEMPLATE == "http_security_headers":
        checks = {
            "content-security-policy": bool(headers.get("content-security-policy")),
            "x-content-type-options": (
                headers.get("x-content-type-options", "").lower() == "nosniff"
            ),
            "x-frame-options": (
                headers.get("x-frame-options", "").lower() in {"deny", "sameorigin"}
            ),
            "referrer-policy": bool(headers.get("referrer-policy")),
            "strict-transport-security": (
                parsed.scheme != "https"
                or bool(headers.get("strict-transport-security"))
            ),
        }
        missing = [name for name, present in checks.items() if not present]
        matched = bool(missing)
        signal = "security_headers_missing" if matched else "security_headers_present"
    elif TEMPLATE == "http_cookie_flags":
        cookie_findings = []
        for raw_cookie in set_cookie_headers:
            parsed_cookie = SimpleCookie()
            try:
                parsed_cookie.load(raw_cookie)
            except CookieError:
                continue
            for name, morsel in parsed_cookie.items():
                missing_flags = []
                if parsed.scheme == "https" and not morsel["secure"]:
                    missing_flags.append("Secure")
                if not morsel["httponly"]:
                    missing_flags.append("HttpOnly")
                if not morsel["samesite"]:
                    missing_flags.append("SameSite")
                if missing_flags:
                    cookie_findings.append({"name": name, "missing_flags": missing_flags})
        matched = bool(cookie_findings)
        signal = (
            "cookie_flags_missing" if matched
            else "cookie_flags_present" if set_cookie_headers
            else "no_cookies_observed"
        )
    elif TEMPLATE == "http_cors_origin":
        allowed_origin = headers.get("access-control-allow-origin", "").strip()
        allow_credentials = (
            headers.get("access-control-allow-credentials", "").strip().lower() == "true"
        )
        origin_accepted = allowed_origin in {"*", EXPECTED["origin"]}
        matched = origin_accepted
        signal = (
            "permissive_origin_policy_observed" if origin_accepted else "origin_not_accepted"
        )

    print(json.dumps({
        "signal": signal,
        "http_status": status,
        "template": TEMPLATE,
        "body_bytes_inspected": len(body),
        **(
            {"missing_security_headers": missing, "checks": checks}
            if TEMPLATE == "http_security_headers" else {}
        ),
        **(
            {"cookie_findings": cookie_findings}
            if TEMPLATE == "http_cookie_flags" else {}
        ),
        **(
            {
                "access_control_allow_origin": allowed_origin,
                "access_control_allow_credentials": allow_credentials,
                "test_origin": EXPECTED["origin"],
            }
            if TEMPLATE == "http_cors_origin" else {}
        ),
    }, ensure_ascii=False))
    return 0 if matched else 1


if __name__ == "__main__":
    raise SystemExit(main())
'''
    source = (
        source.replace("__TIMEOUT__", str(timeout_seconds))
        .replace("__TEMPLATE__", json.dumps(template))
        .replace("__EXPECTED__", encoded_expected)
    )
    contract = {
        "objective": {
            "http_status": "Check whether the target returns the selected HTTP status.",
            "http_header": "Check whether the selected response header has the expected value.",
            "http_body_marker": (
                "Check whether a bounded response body contains the selected marker."
            ),
            "http_reflected_marker": (
                "Check whether a unique marker in an operator-selected query parameter "
                "is reflected raw or HTML-escaped in the bounded response body."
            ),
            "http_security_headers": (
                "Review a bounded set of browser security response headers."
            ),
            "http_cookie_flags": (
                "Review Secure, HttpOnly and SameSite attributes without exposing cookie values."
            ),
            "http_cors_origin": (
                "Observe whether the endpoint accepts a controlled cross-origin Origin header."
            ),
        }[template],
        "success_criteria": (
            ["A diagnostic signal is reported; this is not proof of exploitability."]
            if template in {
                "http_reflected_marker", "http_security_headers",
                "http_cookie_flags", "http_cors_origin",
            }
            else ["The generated check reports signal=matched."]
        ),
        "failure_criteria": (
            ["No diagnostic weakness signal is observed, or the response is inconclusive."]
            if template in {
                "http_reflected_marker", "http_security_headers",
                "http_cookie_flags", "http_cors_origin",
            }
            else ["The generated check reports signal=not_matched or signal=error."]
        ),
        "max_impact": "low_impact",
        "timeout_seconds": timeout_seconds,
        "cleanup": (
            "No cleanup operation is implemented. Verify the endpoint is safe for one GET; "
            "GET may still cause application-specific side effects."
        ),
        "weakness_context": {"cwe_ids": normalized_cwe_ids},
    }
    usage_guide = {
        "prerequisites": [
            "An explicitly authorized, in-scope HTTP(S) URL.",
            "Confirm that issuing one GET to this endpoint is appropriate for the assessment.",
            "Python 3.10 or newer.",
        ],
        "dependencies": ["Python standard library only; no package installation required."],
        "configuration": [
            f"Request timeout: {timeout_seconds} seconds.",
            "TLS certificate verification uses Python's default verified HTTPS context.",
            "Redirects are not followed; URL credentials are rejected.",
        ],
        "parameters": [
            "Required runtime parameter: --url with the authorized HTTP(S) endpoint.",
            f"Template: {template}.",
            *(
                [
                    f"Query parameter: {normalized_parameter}.",
                    f"Reflection marker: {normalized_reflection_marker}.",
                ]
                if template == "http_reflected_marker" else []
            ),
        ],
        "invocation": "python generated_poc.py --url https://<authorized-target>/<path>",
        "expected_output": (
            "JSON reports raw/escaped reflection; this is not XSS confirmation."
            if template == "http_reflected_marker"
            else (
                "JSON reports missing security headers and per-header checks."
                if template == "http_security_headers"
                else (
                    "JSON reports cookie names and missing flags, never cookie values."
                    if template == "http_cookie_flags"
                    else (
                        "JSON reports whether the controlled Origin was accepted."
                        if template == "http_cors_origin"
                        else "JSON reports matched, not_matched or error."
                    )
                )
            )
        ),
        "troubleshooting": [
            "signal=error: check DNS, connectivity, TLS trust and the configured timeout.",
            *(
                [
                    (
                        "escaped_reflection_observed means the marker was present "
                        "in HTML-escaped form."
                    ),
                    (
                        "not_reflected may mean the parameter was ignored, transformed "
                        "or not returned."
                    ),
                ]
                if template == "http_reflected_marker" else []
            ),
            *(
                ["A missing header is not by itself proof of a vulnerability."]
                if template == "http_security_headers" else []
            ),
            *(
                ["No cookies observed means this response did not set a cookie."]
                if template == "http_cookie_flags" else []
            ),
            *(
                ["A CORS response header alone does not establish sensitive data exposure."]
                if template == "http_cors_origin" else []
            ),
            (
                "signal=not_matched: inspect the observed status/response "
                "and verify the selected marker."
            ),
            "HTTP 3xx is reported without following the redirect.",
        ],
        "limitations": [
            (
                "One unauthenticated GET only; no cookies, credentials, request body "
                "or custom headers."
            ),
            "The full response body is inspected for the selected diagnostic marker.",
            *(
                [
                    "The reflected-marker check never executes JavaScript or browser code.",
                    "Raw reflection is a diagnostic signal, not proof of XSS or exploitability.",
                    "One query parameter is appended to the operator-supplied URL.",
                ]
                if template == "http_reflected_marker" else []
            ),
            (
                "A matching response is a diagnostic signal, not proof of vulnerability "
                "or exploitability."
            ),
            "GET is not guaranteed to be side-effect-free on every application.",
        ],
        "cleanup": (
            "No cleanup operation is implemented; terminate the process after "
            "the single request."
        ),
    }
    return {
        "source_code": source,
        "usage_guide": usage_guide,
        "validation_contract": contract,
        "generator": GENERATOR_ID,
        "generator_version": GENERATOR_VERSION,
        "template": template,
        "parameters": {
            "timeout_seconds": timeout_seconds,
            "expected_status": expected_status if template == "http_status" else None,
            "header_name": normalized_header if template == "http_header" else None,
            "header_value": normalized_header_value if template == "http_header" else None,
            "body_marker": normalized_marker if template == "http_body_marker" else None,
            "parameter_name": normalized_parameter if template == "http_reflected_marker" else None,
            "reflection_marker": (
                normalized_reflection_marker if template == "http_reflected_marker" else None
            ),
        },
        "execution_note": (
            "Generation and static validation do not perform network access. "
            "The source makes one operator-invoked HTTP GET and is not executed by APTT."
            + (
                " The reflected-marker template appends one query parameter and does not "
                "execute JavaScript."
                if template == "http_reflected_marker" else ""
            )
        ),
    }



def build_vulnerability_poc_template(
    *,
    cwe_profile: dict[str, object] | None = None,
    cve_candidate: dict[str, object] | None = None,
) -> dict[str, object]:
    """Build one editable executable request template for a specific CWE or CVE.

    The profile is embedded into the generated source and retained as provenance.
    CVE candidates enrich the template with the exact advisory description,
    severity, affected state and references supplied by APTT research.
    """
    if cwe_profile is None and cve_candidate is None:
        raise ValueError("A CWE profile or CVE candidate is required.")
    cwe = dict(cwe_profile or {})
    cve = dict(cve_candidate or {})
    cwe_id = str(cwe.get("cwe_id") or "")
    cve_id = str(cve.get("cve_id") or "")
    if cwe_id and re.fullmatch(r"CWE-\d+", cwe_id) is None:
        raise ValueError("CWE template profile has an invalid identifier.")
    if cve_id and re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id) is None:
        raise ValueError("CVE candidate has an invalid identifier.")
    template_id = (
        str(cwe.get("template_id")) if cwe_id
        else cve_id.lower().replace("-", "_")
    )
    cwe_plan = {
        "title": str(cwe.get("label") or cwe_id or ""),
        "objective": str(cwe.get("validation_guidance") or ""),
        "domain": str(cwe.get("domain") or "general"),
        "catalog_status": str(cwe.get("catalog_status") or "generic"),
        "required_evidence": list(cwe.get("required_evidence") or []),
        "steps": [
            "Review the linked Finding, source report and evidence references.",
            "Confirm the affected component, product, exact version and prerequisites.",
            "Define a positive reproduction and a negative control for this weakness.",
            "Configure the request and assertions below to match the observed "
            "application behavior.",
            "Compare the result with the required evidence and record alternative explanations.",
        ],
    } if cwe_id else None
    cve_reference_records = [
        {
            "source": str(item.get("source") or ""),
            "url": str(item.get("url") or ""),
            "title": str(item.get("title") or ""),
            "description": item.get("description"),
            "confidence": str(item.get("confidence") or "unverified"),
            "validated": bool(item.get("validated", False)),
        }
        for item in cve.get("poc_references", [])
        if isinstance(item, dict)
    ] if isinstance(cve.get("poc_references"), list) else []
    cve_references = [item["url"] for item in cve_reference_records if item["url"]]
    cve_evidence = [
        {
            "source": str(item.get("source") or ""),
            "url": str(item.get("url") or ""),
            "retrieved_at": item.get("retrieved_at"),
            "note": item.get("note"),
        }
        for item in cve.get("evidence", [])
        if isinstance(item, dict)
    ] if isinstance(cve.get("evidence"), list) else []
    cve_applicability = (
        assess_cve_applicability(
            candidate=cve,
            observed_component=cve.get("observed_component", {})
            if isinstance(cve.get("observed_component"), dict) else {},
        )
        if cve_id else None
    )
    cve_plan = {
        "title": f"Reproduction plan for {cve_id}",
        "objective": str(cve.get("description") or ""),
        "affected": cve.get("affected", "unknown"),
        "applicability_assessment": cve_applicability,
        "component_applicability": list(cve.get("component_applicability") or []),
        "runtime_container_applicability": list(
            cve.get("runtime_container_applicability") or []
        ),
        "severity": cve.get("severity"),
        "cvss_score": cve.get("cvss_score"),
        "cvss_vector": cve.get("cvss_vector"),
        "published": cve.get("published"),
        "last_modified": cve.get("last_modified"),
        "kev": bool(cve.get("kev", False)),
        "public_poc": bool(cve.get("public_poc", bool(cve_references))),
        "poc_validated": bool(cve.get("poc_validated", False)),
        "exploitation_status": cve.get("exploitation_status", "unknown"),
        "confidence": cve.get("confidence", "unverified"),
        "references": cve_references,
        "public_poc_sources": cve_reference_records,
        "source_evidence": cve_evidence,
        "steps": [
            "Confirm the exact vendor, product, version, platform and configuration.",
            "Review the advisory and each linked public PoC reference.",
            "Identify the vulnerable entry point and documented preconditions.",
            "Configure the request and assertions to reproduce the documented behavior.",
            "Compare the result with an unaffected or fixed version when available.",
        ],
    } if cve_id else None
    test_plan = cwe_plan or cve_plan or {
        "title": "Finding-context reproduction plan",
        "objective": "Reproduce the observed behavior from the linked Finding evidence.",
        "steps": [
            "Review the Finding and its source report.",
            "Confirm the affected component and prerequisites.",
            "Define positive and negative reproduction cases.",
            "Configure the request and assertions below.",
        ],
    }
    profile = {
        "template_id": template_id,
        "cwe": cwe,
        "cve": {
            "cve_id": cve_id or None,
            "description": str(cve.get("description") or ""),
            "severity": cve.get("severity"),
            "cvss_score": cve.get("cvss_score"),
            "cvss_vector": cve.get("cvss_vector"),
            "affected": cve.get("affected", "unknown"),
            "applicability_assessment": cve_applicability,
            "component_applicability": list(cve.get("component_applicability") or []),
            "runtime_container_applicability": list(
                cve.get("runtime_container_applicability") or []
            ),
            "references": cve_references,
            "public_poc_sources": cve_reference_records,
            "source_evidence": cve_evidence,
        } if cve_id else None,
        "test_plan": test_plan,
    }
    encoded_profile = json.dumps(profile, ensure_ascii=False, sort_keys=True)
    source = '''"""Editable APTT CWE/CVE-context PoC request template.

The profile below is generated from the selected CWE/CVE research context.
Edit the request, assertions and cleanup for the actual target and reproduction.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

PROFILE = json.loads(__PROFILE__)


def main() -> int:
    parser = argparse.ArgumentParser(description="CWE/CVE-context PoC template")
    parser.add_argument("--url")
    parser.add_argument("--method", default="GET")
    parser.add_argument("--header", action="append", default=[])
    parser.add_argument("--body")
    parser.add_argument("--expect-status", type=int, action="append", default=[])
    parser.add_argument("--expect-marker")
    parser.add_argument("--timeout", type=float, default=10)
    parser.add_argument(
        "--show-plan", action="store_true",
        help="Print the CWE/CVE-specific reproduction plan without sending a request",
    )
    args = parser.parse_args()
    if args.show_plan:
        print(json.dumps(PROFILE, ensure_ascii=False, indent=2))
        return 0
    if not args.url:
        parser.error("--url is required unless --show-plan is selected")
    parsed = urlsplit(args.url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        parser.error("--url must be an HTTP(S) URL with a hostname")
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    headers = {}
    for value in args.header:
        name, separator, content = value.partition(":")
        if not separator or not name.strip():
            parser.error("--header must use 'Name: value' syntax")
        headers[name.strip()] = content.strip()
    request = Request(
        args.url,
        data=args.body.encode("utf-8") if args.body is not None else None,
        headers=headers,
        method=args.method.upper(),
    )
    try:
        try:
            with urlopen(request, timeout=args.timeout) as response:
                status = int(response.status)
                response_headers = dict(response.headers.items())
                response_body = response.read()
        except HTTPError as exc:
            status = int(exc.code)
            response_headers = dict(exc.headers.items()) if exc.headers else {}
            response_body = exc.read()
            exc.close()
    except (URLError, TimeoutError, OSError) as exc:
        print(json.dumps({
            "template": PROFILE["template_id"],
            "outcome": "inconclusive",
            "error": type(exc).__name__,
        }))
        return 2
    checks = {
        "expected_status": (
            status in args.expect_status if args.expect_status else None
        ),
        "expected_marker": (
            args.expect_marker.encode("utf-8") in response_body
            if args.expect_marker is not None else None
        ),
    }
    evaluated = [value for value in checks.values() if value is not None]
    outcome = (
        "matched" if evaluated and all(evaluated)
        else "not_matched" if evaluated
        else "response_observed"
    )
    print(json.dumps({
        "template": PROFILE["template_id"],
        "profile": PROFILE,
        "outcome": outcome,
        "request_method": args.method.upper(),
        "http_status": status,
        "response_headers": response_headers,
        "response_body_bytes": len(response_body),
        "response_body_sha256": hashlib.sha256(response_body).hexdigest(),
        "response_body_excerpt": response_body[:4096].decode("utf-8", errors="replace"),
        "checks": checks,
    }, ensure_ascii=False))
    return 0 if outcome != "not_matched" else 1


if __name__ == "__main__":
    raise SystemExit(main())
'''
    source = source.replace("__PROFILE__", json.dumps(encoded_profile, ensure_ascii=False))
    objective = (
        str(cwe.get("validation_guidance") or cwe.get("label") or cwe_id)
        if cwe_id else str(cve.get("description") or cve_id)
    )
    return {
        "source_code": source,
        "generator": "aptt-vulnerability-template",
        "generator_version": "1.1.0",
        "template": template_id,
        "parameters": {
            "cwe_id": cwe_id or None,
            "cve_id": cve_id or None,
        },
        "validation_contract": {
            "kind": "diagnostic",
            "objective": objective,
            "weakness_context": profile,
            "test_plan": test_plan,
            "success_criteria": [
                "The configured positive and negative request assertions are reproducible.",
                "Observed response evidence is retained with the exact PoC revision.",
            ],
            "failure_criteria": [
                "The expected response assertions do not match or the request is inconclusive."
            ],
            "max_impact": "operator_configured",
            "timeout_seconds": 10,
            "cleanup": "Describe and implement cleanup for any state-changing request before use.",
        },
        "usage_guide": {
            "language": "python",
            "prerequisites": [
                "Python 3.11 or newer.",
                "An operator-selected target and reproduction request.",
                "Edit the generated request and assertions for the actual CWE/CVE behavior.",
            ],
            "invocation": (
                "python generated_poc.py --show-plan  # inspect the generated plan\n"
                "python generated_poc.py --url https://target.example/path  # run the request"
            ),
            "expected_output": (
                "The first command prints the identifier-specific plan. The request command "
                "emits JSON with the profile, response metadata, digest, excerpt and assertions."
            ),
            "cleanup": "Define cleanup in the editable source when the test changes target state.",
        },
        "execution_note": (
            "The generated template is editable and can be executed as a PoC revision. "
            "Generation itself performs no target requests."
        ),
        "execution_performed": False,
        "network_requests_performed": 0,
    }


def _build_authorization_matrix_source() -> str:
    """Return a flexible multi-principal HTTP authorization proof harness."""
    return '''"""Editable APTT authorization-matrix PoC generated from Finding context.

Configure the target request and principals for the actual authorization rule.
Any HTTP method, custom headers, authentication values and request bodies are
supported. Response differences are observations, not an automatic verdict.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen


PROFILE = json.loads(__PROFILE__)


def _expand(value: str, object_id: str, principal: str) -> str:
    return value.replace("{object_id}", object_id).replace("{principal}", principal)


def main() -> int:
    parser = argparse.ArgumentParser(description="APTT multi-principal authorization PoC")
    parser.add_argument("--show-plan", action="store_true")
    parser.add_argument(
        "--url", help="Target URL with optional {object_id}/{principal} placeholders"
    )
    parser.add_argument("--method", default="GET", help="Any HTTP method supported by the target")
    parser.add_argument(
        "--header", action="append", default=[], help="Request header Name: value; repeatable"
    )
    parser.add_argument(
        "--principal", action="append", default=[], help="Principal label=ENV_VAR; repeatable"
    )
    parser.add_argument("--authorization-header", default="Authorization")
    parser.add_argument("--object-id", default="")
    parser.add_argument("--body", default=None)
    parser.add_argument("--body-file", default=None)
    parser.add_argument("--expect-status", action="append", type=int, default=[])
    parser.add_argument(
        "--expect-status-for", action="append", default=[], metavar="PRINCIPAL=CODE",
        help="Expected HTTP status for one principal; repeatable",
    )
    parser.add_argument("--expect-marker", action="append", default=[])
    parser.add_argument(
        "--expect-marker-for", action="append", default=[], metavar="PRINCIPAL=MARKER",
        help="Expected response marker for one principal; repeatable",
    )
    parser.add_argument("--timeout", type=float, default=None)
    args = parser.parse_args()

    if args.show_plan:
        print(json.dumps({
            "profile": PROFILE,
            "request": {
                "method": args.method.upper(),
                "url": args.url,
                "header_names": [item.partition(":")[0].strip() for item in args.header],
                "principal_labels": [item.partition("=")[0].strip() for item in args.principal],
                "object_id_supplied": bool(args.object_id),
                "body_supplied": args.body is not None or bool(args.body_file),
                "expected_statuses": args.expect_status,
                "expected_markers": args.expect_marker,
                "timeout_seconds": args.timeout,
            },
        }, ensure_ascii=False, indent=2))
        return 0

    if not args.url:
        parser.error("--url is required unless --show-plan is selected")
    parsed = urlsplit(args.url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        parser.error("--url must be an HTTP(S) URL with a hostname")
    if args.timeout is not None and args.timeout <= 0:
        parser.error("--timeout must be positive")
    if args.body is not None and args.body_file is not None:
        parser.error("--body and --body-file cannot be supplied together")
    if not args.authorization_header.strip():
        parser.error("--authorization-header cannot be empty")

    header_templates = []
    for value in args.header:
        name, separator, content = value.partition(":")
        if not separator or not name.strip():
            parser.error("--header must use 'Name: value' syntax")
        header_templates.append((name.strip(), content.strip()))

    principals = []
    for value in args.principal:
        label, separator, environment_name = value.partition("=")
        if not separator or not label.strip() or not environment_name.strip():
            parser.error("--principal must use 'label=ENV_VAR' syntax")
        token = os.environ.get(environment_name.strip())
        if token is None:
            parser.error("Environment variable for principal " + label.strip() + " is not set")
        principals.append((label.strip(), token))
    if not principals:
        principals = [("anonymous", None)]
    principal_labels = [label for label, _token in principals]
    if len(principal_labels) != len(set(principal_labels)):
        parser.error("--principal labels must be unique")

    expected_status_by_principal = {}
    for value in args.expect_status_for:
        label, separator, raw_status = value.partition("=")
        if not separator or not label.strip():
            parser.error("--expect-status-for must use PRINCIPAL=CODE syntax")
        try:
            expected_status_by_principal.setdefault(label.strip(), []).append(int(raw_status))
        except ValueError:
            parser.error("--expect-status-for requires an integer HTTP status")

    expected_marker_by_principal = {}
    for value in args.expect_marker_for:
        label, separator, marker = value.partition("=")
        if not separator or not label.strip() or not marker:
            parser.error("--expect-marker-for must use PRINCIPAL=MARKER syntax")
        expected_marker_by_principal.setdefault(label.strip(), []).append(marker)

    configured_principals = {label for label, _token in principals}
    unknown_expectation_principals = (
        set(expected_status_by_principal) | set(expected_marker_by_principal)
    ) - configured_principals
    if unknown_expectation_principals:
        parser.error(
            "Expectations reference unknown principals: "
            + ", ".join(sorted(unknown_expectation_principals))
        )

    if args.body is not None:
        body_template = args.body.encode("utf-8")
    elif args.body_file:
        body_template = Path(args.body_file).read_bytes()
    else:
        body_template = None

    baseline_status = None
    baseline_digest = None
    baseline_principal = None
    differential_observed = False
    request_errors = False
    all_checks_passed = True
    principal_results = []

    for label, token in principals:
        request_url = _expand(args.url, args.object_id, label)
        request_headers = {
            _expand(name, args.object_id, label): _expand(value, args.object_id, label)
            for name, value in header_templates
        }
        if token is not None:
            request_headers[args.authorization_header] = token
        request_body = body_template
        if request_body is not None:
            request_body = request_body.replace(
                b"{object_id}", args.object_id.encode("utf-8")
            ).replace(b"{principal}", label.encode("utf-8"))

        request = Request(
            request_url, data=request_body, headers=request_headers,
            method=args.method.upper(),
        )
        try:
            try:
                with urlopen(request, timeout=args.timeout) as response:
                    status = int(response.status)
                    response_headers = dict(response.headers.items())
                    response_body = response.read()
            except HTTPError as exc:
                status = int(exc.code)
                response_headers = dict(exc.headers.items()) if exc.headers else {}
                response_body = exc.read()
                exc.close()
        except (URLError, TimeoutError, OSError) as exc:
            request_errors = True
            all_checks_passed = False
            principal_results.append({
                "principal": label, "outcome": "request_error",
                "error": type(exc).__name__,
            })
            continue

        digest = hashlib.sha256(response_body).hexdigest()
        expected_statuses = (
            args.expect_status + expected_status_by_principal.get(label, [])
        )
        status_check = status in expected_statuses if expected_statuses else None
        expected_markers = (
            args.expect_marker + expected_marker_by_principal.get(label, [])
        )
        marker_checks = {
            marker: marker.encode("utf-8") in response_body
            for marker in expected_markers
        }
        evaluated = (
            ([status_check] if status_check is not None else [])
            + list(marker_checks.values())
        )
        checks_passed = all(evaluated) if evaluated else True
        all_checks_passed = all_checks_passed and checks_passed

        if baseline_status is None:
            baseline_status, baseline_digest, baseline_principal = status, digest, label
            equal_to_baseline = None
        else:
            equal_to_baseline = status == baseline_status and digest == baseline_digest
            if not equal_to_baseline:
                differential_observed = True

        principal_results.append({
            "principal": label,
            "outcome": "checks_matched" if checks_passed else "checks_not_matched",
            "request_method": args.method.upper(),
            "request_url": request_url,
            "request_header_names": sorted(request_headers),
            "request_body_bytes": len(request_body or b""),
            "request_body_sha256": (
                hashlib.sha256(request_body).hexdigest()
                if request_body is not None
                else None
            ),
            "http_status": status,
            "response_headers": response_headers,
            "response_body_bytes": len(response_body),
            "response_body_sha256": digest,
            "response_body_excerpt": response_body[:4096].decode("utf-8", errors="replace"),
            "checks": {
                "expected_status": status_check,
                "expected_statuses": expected_statuses,
                "expected_markers": marker_checks,
            },
            "checks_passed": checks_passed,
            "response_equal_to_baseline": equal_to_baseline,
        })

    if request_errors:
        outcome = "inconclusive"
    elif all_checks_passed:
        outcome = "checks_matched"
    else:
        outcome = "checks_not_matched"
    print(json.dumps({
        "template": PROFILE["template"],
        "profile": PROFILE,
        "outcome": outcome,
        "comparison": {
            "baseline_principal": baseline_principal,
            "differential_observed": differential_observed,
            "interpretation": (
                "Compare each response with the application's documented authorization policy. "
                "A difference or match is an observation, not an automatic vulnerability verdict."
            ),
        },
        "principal_results": principal_results,
    }, ensure_ascii=False))
    return 2 if request_errors else 0 if all_checks_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
'''


def build_exploit_poc_scaffold(
    *,
    cve_ids: list[str] | None = None,
    cwe_ids: list[str] | None = None,
    finding_context: dict[str, object] | None = None,
) -> dict[str, object]:
    """Build an editable, runnable HTTP PoC harness carrying the Finding's CVE/CWE context."""
    normalized_cves = sorted({
        item.strip().upper() for item in (cve_ids or []) if item.strip()
    })
    normalized_cwes = sorted({
        item.strip().upper() for item in (cwe_ids or []) if item.strip()
    })
    if any(re.fullmatch(r"CVE-\d{4}-\d{4,}", item) is None for item in normalized_cves):
        raise ValueError("Exploit scaffold CVE identifiers must use CVE-YYYY-NNNN format.")
    if any(re.fullmatch(r"CWE-\d+", item) is None for item in normalized_cwes):
        raise ValueError("Exploit scaffold CWE identifiers must use CWE-N format.")

    authorization_cwes = {
        "CWE-284", "CWE-285", "CWE-639", "CWE-862", "CWE-863"
    }
    authorization_template = bool(authorization_cwes.intersection(normalized_cwes))
    template_id = (
        "http_authorization_matrix" if authorization_template else "http_request_exploit"
    )
    profile = {
        "cve_ids": normalized_cves,
        "cwe_ids": normalized_cwes,
        "finding_context": dict(finding_context or {}),
        "template": template_id,
        "purpose": (
            "Compare operator-configured requests across multiple principals "
            "for authorization behavior."
            if authorization_template
            else (
                "Editable request-based reproduction harness. Configure the method, URL, "
                "headers, credentials, body, assertions and any follow-up logic for the "
                "specific vulnerability and target."
            )
        ),
    }
    generic_source = '''"""Editable APTT request-based PoC generated from Finding context.

Configure the request and assertions for the actual vulnerability. This source is
ordinary operator-editable Python: it supports arbitrary HTTP methods, headers,
credentials, request bodies, redirects and response inspection. It does not impose
a GET-only or read-only execution model.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen


PROFILE = json.loads(__PROFILE__)


def main() -> int:
    parser = argparse.ArgumentParser(description="APTT editable HTTP PoC")
    parser.add_argument("--show-plan", action="store_true")
    parser.add_argument("--url", help="Target URL for the reproduction request")
    parser.add_argument(
        "--method", default="GET",
        help="HTTP method (GET, POST, PUT, PATCH, DELETE, etc.)",
    )
    parser.add_argument(
        "--header", action="append", default=[],
        help="Request header in Name: value form; repeatable",
    )
    parser.add_argument(
        "--authorization-env", default="",
        help="Optional environment variable containing Authorization value",
    )
    parser.add_argument("--body", default=None, help="Request body text")
    parser.add_argument(
        "--body-file", default=None, help="Read request body bytes from this file",
    )
    parser.add_argument(
        "--expect-status", action="append", type=int, default=[],
        help="Expected HTTP status; repeatable",
    )
    parser.add_argument(
        "--expect-marker", action="append", default=[],
        help="Expected response-body marker; repeatable",
    )
    parser.add_argument(
        "--timeout", type=float, default=None,
        help="Optional request timeout in seconds",
    )
    parser.add_argument("--authorization-reference", default="")
    args = parser.parse_args()

    if args.show_plan:
        print(json.dumps({"profile": PROFILE, "request": {
            "method": args.method.upper(), "url": args.url,
            "headers": args.header, "body_file": args.body_file,
            "body_supplied": args.body is not None,
            "expected_status": args.expect_status,
            "expected_markers": args.expect_marker,
            "timeout_seconds": args.timeout,
        }}, ensure_ascii=False, indent=2))
        return 0
    if not args.url:
        parser.error("--url is required unless --show-plan is selected")
    parsed = urlsplit(args.url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        parser.error("--url must be an HTTP(S) URL with a hostname")
    if args.timeout is not None and args.timeout <= 0:
        parser.error("--timeout must be positive")
    if args.body is not None and args.body_file is not None:
        parser.error("--body and --body-file cannot be supplied together")

    headers = {}
    for value in args.header:
        name, separator, content = value.partition(":")
        if not separator or not name.strip():
            parser.error("--header must use 'Name: value' syntax")
        headers[name.strip()] = content.strip()
    if args.authorization_env:
        authorization = os.environ.get(args.authorization_env)
        if authorization is not None:
            headers["Authorization"] = authorization

    body = args.body.encode("utf-8") if args.body is not None else None
    if args.body_file:
        body = Path(args.body_file).read_bytes()
    request = Request(
        args.url,
        data=body,
        headers=headers,
        method=args.method.upper(),
    )
    try:
        try:
            with urlopen(request, timeout=args.timeout) as response:
                status = int(response.status)
                response_headers = dict(response.headers.items())
                response_body = response.read()
        except HTTPError as exc:
            status = int(exc.code)
            response_headers = dict(exc.headers.items()) if exc.headers else {}
            response_body = exc.read()
            exc.close()
    except (URLError, TimeoutError, OSError) as exc:
        print(json.dumps({
            "template": PROFILE["template"],
            "outcome": "inconclusive",
            "error": type(exc).__name__,
        }))
        return 2

    status_check = (
        status in args.expect_status if args.expect_status else None
    )
    marker_checks = [
        marker.encode("utf-8") in response_body for marker in args.expect_marker
    ]
    checks = {
        "expected_status": status_check,
        "expected_markers": marker_checks,
    }
    evaluated = ([status_check] if status_check is not None else []) + marker_checks
    outcome = (
        "matched" if evaluated and all(evaluated)
        else "not_matched" if evaluated
        else "response_observed"
    )
    print(json.dumps({
        "template": PROFILE["template"],
        "profile": PROFILE,
        "outcome": outcome,
        "request_method": args.method.upper(),
        "http_status": status,
        "response_headers": response_headers,
        "response_body_bytes": len(response_body),
        "response_body_sha256": hashlib.sha256(response_body).hexdigest(),
        "response_body_excerpt": response_body[:4096].decode("utf-8", errors="replace"),
        "checks": checks,
        "authorization_reference": args.authorization_reference or None,
    }, ensure_ascii=False))
    return 0 if outcome != "not_matched" else 1


if __name__ == "__main__":
    raise SystemExit(main())
'''
    source = (
        _build_authorization_matrix_source()
        if authorization_template
        else generic_source
    )
    encoded_profile = json.dumps(profile, ensure_ascii=False, default=str)
    source = source.replace(
        "__PROFILE__", json.dumps(encoded_profile, ensure_ascii=False)
    )
    identifiers = ", ".join([*normalized_cves, *normalized_cwes])
    objective = (
        (
            "Compare operator-configured request outcomes across principals for "
            if authorization_template
            else "Build and verify a request-based reproduction for "
        )
        + identifiers
        if identifiers
        else "Build and verify the reproduction described by the selected Finding."
    )
    return {
        "source_code": source,
        "generator": "aptt-exploit-http",
        "generator_version": "2.0.0",
        "template": template_id,
        "parameters": profile,
        "validation_contract": {
            "kind": "exploit",
            "status": "operator_editable",
            "objective": objective,
            "weakness_context": profile,
            "vulnerability_context": profile,
            "prerequisites": [
                "The affected component and reproduction conditions from the Finding.",
                "The target request and any required credentials or body data.",
            ],
            "expected_impact": (
                "The request and its side effects are determined by the operator's "
                "selected method, headers, body and target behavior."
            ),
            "risk": (
                "The configured request may read or change target state according to "
                "its method, body, credentials and application behavior."
            ),
            "limitations": [
                "The generated harness requires target-specific request and assertion edits.",
                "Response matching does not independently prove exploitability.",
            ],
            "acknowledgement_required": True,
            "request_capabilities": [
                "Any HTTP method supported by the target application.",
                "Operator-defined headers and authentication.",
                "Inline or file-backed request bodies.",
                "Response status, header and body assertions.",
                "Default redirect handling with editable source.",
                "Optional request timeout and working-directory-independent file inputs.",
                *(
                    [
                        "Multiple principals configured through environment variables.",
                        "Object-ID and principal placeholders in URLs, headers and bodies.",
                        "Per-principal response comparison for authorization review.",
                    ]
                    if authorization_template else []
                ),
            ],
            "required_operator_work": [
                "Configure the request for the exact affected component and vulnerability.",
                "Define positive, negative and inconclusive outcomes.",
                "Record prerequisites, expected side effects and cleanup/recovery steps.",
                "Edit the generated source directly or save changes as a new PoC revision.",
            ],
            "execution_policy": {
                "generated_source_executed": False,
                "network_requests_performed": 0,
                "runtime_requests": (
                    "Only when the operator explicitly executes the selected revision."
                ),
                "operator_risk_acknowledgement_required": True,
            },
            "max_impact": "operator_configured",
        },
        "usage_guide": {
            "language": "python",
            "prerequisites": [
                "Python 3.11 or newer.",
                "The target-specific request, credentials and expected behavior.",
                "Any request body file referenced by the command.",
            ],
            "invocation": (
                (
                    "python exploit_poc.py --show-plan\n"
                    "python exploit_poc.py --url "
                    "'https://target.example/objects/{object_id}' --method PATCH "
                    "--principal owner=OWNER_TOKEN --principal other=OTHER_TOKEN "
                    "--object-id 42 --body-file request.json"
                )
                if authorization_template
                else (
                    "python exploit_poc.py --show-plan\n"
                    "python exploit_poc.py --url https://target.example/path "
                    "--method POST --header 'Content-Type: application/json' "
                    "--body '{\"id\":1}' --expect-status 200"
                )
            ),
            "expected_output": (
                (
                    "JSON containing the Finding context, each principal's response, "
                    "status/body digest, configured assertions and response comparison."
                )
                if authorization_template
                else (
                    "JSON containing the selected CVE/CWE context, request method, "
                    "response status and headers, body size/digest/excerpt, and assertions."
                )
            ),
            "limitations": [
                "The initial request and assertions are a configurable harness; "
                "operator edits provide the target-specific vulnerability logic.",
                "A matching response is evidence for review, not by itself "
                "a vulnerability verdict.",
            ],
            "cleanup": (
                "Document and implement cleanup for any state-changing request "
                "in the editable source."
            ),
        },
        "execution_note": (
            "The generated source is an editable request-based PoC harness. "
            "It supports operator-selected HTTP methods, headers, authentication, "
            "request bodies and assertions. Generation itself makes no target requests."
        ),
        "execution_performed": False,
        "network_requests_performed": 0,
        "source_code_executed": False,
    }
