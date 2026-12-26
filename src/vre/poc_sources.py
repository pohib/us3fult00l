"""Bounded public GitHub PoC source retrieval and review.

Only HTTPS GitHub blob/raw URLs are accepted. Retrieved source is never executed.
"""
from __future__ import annotations

import ast
import hashlib
import json
import re
import ssl
from datetime import UTC, datetime
from urllib.error import HTTPError, URLError
from urllib.parse import quote, unquote, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from vre.poc_source_analysis import analyze_source_behavior

MAX_SOURCE_BYTES = 1_000_000
DEFAULT_TIMEOUT_SECONDS = 10
MAX_TIMEOUT_SECONDS = 20
_ALLOWED_EXTENSIONS = {
    ".py": "python",
    ".ps1": "powershell",
    ".sh": "bash",
    ".bash": "bash",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".go": "go",
    ".rb": "ruby",
    ".php": "php",
    ".java": "java",
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".hpp": "cpp",
    ".cs": "csharp",
}
_INDICATORS = (
    (r"\b(eval|exec)\s*\(", "Dynamic code evaluation"),
    (r"\b(subprocess\.(run|Popen|call)|os\.system)\s*\(", "Process execution"),
    (r"\b(shutil\.rmtree|os\.remove|os\.unlink)\s*\(", "Filesystem deletion"),
    (r"\b(socket|requests|httpx|urllib)\.", "Network communication"),
    (r"(?i)(password|passwd|api[_-]?key|token)\s*=\s*['\"][^'\"]{6,}['\"]",
     "Possible hard-coded credential"),
)


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _canonicalize_source_url(source_url: str) -> dict[str, str]:
    raw = source_url.strip()
    if not raw or len(raw) > 2048:
        raise ValueError("Source URL must contain 1 to 2048 characters.")
    try:
        parsed = urlsplit(raw)
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Source URL is malformed.") from exc
    if (
        parsed.scheme != "https"
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or port not in (None, 443)
    ):
        raise ValueError("Only credential-free HTTPS GitHub source URLs are accepted.")
    host = (parsed.hostname or "").lower()
    parts = [unquote(item) for item in parsed.path.split("/") if item]
    if any(item in {".", ".."} or "\\" in item or "/" in item for item in parts):
        raise ValueError("Source URL contains an invalid path segment.")
    if host == "raw.githubusercontent.com":
        if len(parts) < 4:
            raise ValueError("Raw GitHub URL must include owner, repository, ref and file path.")
        owner, repository, revision = parts[:3]
        file_path = "/".join(parts[3:])
        encoded_path = quote(file_path, safe="/-._~!$&()+,;=@")
        raw_url = (
            f"https://raw.githubusercontent.com/{owner}/{repository}/{revision}/{encoded_path}"
        )
        web_url = f"https://github.com/{owner}/{repository}/blob/{revision}/{encoded_path}"
    elif host == "github.com":
        if len(parts) < 5 or parts[2] != "blob":
            raise ValueError("GitHub source URL must point to a file using /blob/<ref>/<path>.")
        owner, repository, _, revision = parts[:4]
        file_path = "/".join(parts[4:])
        encoded_path = quote(file_path, safe="/-._~!$&()+,;=@")
        raw_url = (
            f"https://raw.githubusercontent.com/{owner}/{repository}/{revision}/{encoded_path}"
        )
        web_url = f"https://github.com/{owner}/{repository}/blob/{revision}/{encoded_path}"
    else:
        raise ValueError(
            "Source host is not allowlisted; only github.com and "
            "raw.githubusercontent.com are supported."
        )
    if (
        not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", owner)
        or not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", repository)
        or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", revision)
        or not file_path
        or len(file_path) > 1024
    ):
        raise ValueError(
            "GitHub source path contains unsupported owner, repository, ref or file path."
        )
    filename = file_path.rsplit("/", 1)[-1]
    extension = "." + filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    language = _ALLOWED_EXTENSIONS.get(extension)
    if language is None:
        raise ValueError("Source file extension is not supported for PoC review.")
    return {
        "source_url": raw,
        "canonical_url": web_url,
        "raw_url": raw_url,
        "owner": owner,
        "repository": repository,
        "revision": revision,
        "file_path": file_path,
        "language": language,
        "license_api_url": f"https://api.github.com/repos/{owner}/{repository}/license",
    }


def _fetch_https(url: str, *, timeout_seconds: int, max_bytes: int) -> bytes:
    request = Request(
        url,
        headers={
            "Accept": "application/vnd.github+json, text/plain, application/octet-stream",
            "User-Agent": "APTT-PoC-Source-Review/1.0",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    opener = build_opener(_NoRedirect())
    try:
        with opener.open(request, timeout=timeout_seconds) as response:
            if response.status != 200:
                raise ValueError(f"GitHub source request returned HTTP {response.status}.")
            declared = response.headers.get("Content-Length")
            if declared and declared.isdigit() and int(declared) > max_bytes:
                raise ValueError("GitHub response exceeds the configured size limit.")
            payload = response.read(max_bytes + 1)
    except HTTPError as exc:
        if 300 <= exc.code < 400:
            raise ValueError("GitHub redirects are not followed during source review.") from exc
        raise ValueError(f"GitHub source request returned HTTP {exc.code}.") from exc
    except (URLError, TimeoutError, OSError, ssl.SSLError) as exc:
        raise ValueError(f"GitHub source request failed: {exc}") from exc
    if len(payload) > max_bytes:
        raise ValueError("GitHub response exceeds the configured size limit.")
    return payload


def _license_metadata(url: str, *, timeout_seconds: int) -> dict[str, object]:
    try:
        payload = _fetch_https(url, timeout_seconds=timeout_seconds, max_bytes=128_000)
        document = json.loads(payload.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
        return {"status": "unknown", "spdx_id": None, "path": None, "url": None}
    if not isinstance(document, dict):
        return {"status": "unknown", "spdx_id": None, "path": None, "url": None}
    license_data = document.get("license")
    if not isinstance(license_data, dict):
        return {"status": "unknown", "spdx_id": None, "path": None, "url": None}
    spdx_id = license_data.get("spdx_id")
    path = document.get("path")
    html_url = document.get("html_url")
    if not isinstance(spdx_id, str) or not spdx_id or spdx_id == "NOASSERTION":
        return {"status": "unknown", "spdx_id": None, "path": path, "url": html_url}
    return {
        "status": "identified",
        "spdx_id": spdx_id,
        "path": path if isinstance(path, str) else None,
        "url": html_url if isinstance(html_url, str) else None,
    }


def inspect_public_poc_source(
    source_url: str, *, timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS
) -> dict[str, object]:
    """Fetch one public source file and return provenance/license/static review data."""
    if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, int):
        raise ValueError("Source review timeout must be an integer from 1 to 20 seconds.")
    if not 1 <= timeout_seconds <= MAX_TIMEOUT_SECONDS:
        raise ValueError("Source review timeout must be an integer from 1 to 20 seconds.")
    location = _canonicalize_source_url(source_url)
    payload = _fetch_https(
        location["raw_url"],
        timeout_seconds=timeout_seconds,
        max_bytes=MAX_SOURCE_BYTES,
    )
    try:
        source_code = payload.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValueError("PoC source must be valid UTF-8 text.") from exc
    if not source_code.strip() or "\x00" in source_code:
        raise ValueError("PoC source is empty or contains binary data.")
    license_info = _license_metadata(
        location["license_api_url"], timeout_seconds=timeout_seconds
    )
    syntax_status = "not_run"
    syntax_summary = "No syntax parser is registered for this source language."
    if location["language"] == "python":
        try:
            ast.parse(source_code, filename=location["file_path"])
        except SyntaxError as exc:
            syntax_status = "failed"
            syntax_summary = f"Python syntax error at line {exc.lineno or '?'}: {exc.msg}"
        else:
            syntax_status = "passed"
            syntax_summary = "Python source parses successfully; it was not executed."
    indicators = [
        label for pattern, label in _INDICATORS if re.search(pattern, source_code)
    ]
    behavior_analysis = analyze_source_behavior(source_code, str(location["language"]))
    review_checks = [
        {
            "check_id": "behavior_analysis",
            "status": behavior_analysis["status"],
            "summary": str(behavior_analysis["summary"]),
            "details": [
                f"line {item['line']}: {item['category']} ({item['indicator']})"
                for item in behavior_analysis["findings"]
            ],
        },
        {"check_id": "source_encoding", "status": "passed", "summary": "Source is UTF-8 text."},
        {"check_id": "syntax", "status": syntax_status, "summary": syntax_summary},
        {
            "check_id": "static_indicators",
            "status": "warning" if indicators else "passed",
            "summary": "Review potentially sensitive source behavior."
            if indicators else "No configured high-risk indicators were detected.",
            "details": indicators,
        },
        {
            "check_id": "license",
            "status": "passed" if license_info["status"] == "identified" else "warning",
            "summary": (
                f"Repository license identified as {license_info['spdx_id']}."
                if license_info["status"] == "identified"
                else "Repository license could not be identified automatically."
            ),
        },
    ]
    return {
        "source_code": source_code,
        "source_sha256": hashlib.sha256(source_code.encode("utf-8")).hexdigest(),
        "source": {
            "canonical_url": location["canonical_url"],
            "raw_url": location["raw_url"],
            "owner": location["owner"],
            "repository": location["repository"],
            "revision": location["revision"],
            "file_path": location["file_path"],
            "language": location["language"],
            "fetched_at": datetime.now(UTC).isoformat(),
            "network_requests_performed": 2,
        },
        "license": license_info,
        "behavior_analysis": behavior_analysis,
        "review": {
            "status": (
                "failed" if syntax_status == "failed"
                else "review_required"
                if indicators or license_info["status"] != "identified"
                else "review_required"
            ),
            "checks": review_checks,
            "source_executed": False,
            "repository_trusted": False,
            "applicability_confirmed": False,
        },
    }


def search_public_poc_repositories(
    *,
    cve_ids: list[str] | None = None,
    cwe_ids: list[str] | None = None,
    terms: list[str] | None = None,
    limit: int = 20,
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
) -> dict[str, object]:
    """Search GitHub repositories for research leads; never treats results as PoCs."""
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 50:
        raise ValueError("Repository search limit must be an integer from 1 to 50.")
    if (
        isinstance(timeout_seconds, bool)
        or not isinstance(timeout_seconds, int)
        or not 1 <= timeout_seconds <= MAX_TIMEOUT_SECONDS
    ):
        raise ValueError("Repository search timeout must be an integer from 1 to 20 seconds.")
    normalized_cves = list(dict.fromkeys(item.strip().upper() for item in (cve_ids or [])))
    normalized_cwes = list(dict.fromkeys(item.strip().upper() for item in (cwe_ids or [])))
    normalized_terms = list(dict.fromkeys(item.strip() for item in (terms or [])))
    if len(normalized_cves) > 5 or any(
        not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", item) for item in normalized_cves
    ):
        raise ValueError("Repository search accepts at most five valid CVE identifiers.")
    if len(normalized_cwes) > 5 or any(
        not re.fullmatch(r"CWE-[0-9]+", item) for item in normalized_cwes
    ):
        raise ValueError("Repository search accepts at most five valid CWE identifiers.")
    if len(normalized_terms) > 5 or any(
        not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._+/#-]{0,99}", item)
        for item in normalized_terms
    ):
        raise ValueError(
            "Repository search accepts at most five plain-text terms of 1 to 100 characters."
        )
    if not normalized_cves and not normalized_cwes and not normalized_terms:
        raise ValueError("Provide at least one CVE, CWE or product/research term.")
    queries = [f'"{item}"' for item in normalized_cves + normalized_cwes]
    queries.extend(f'"{item}" PoC' for item in normalized_terms)
    queries = queries[:10]
    candidates: dict[str, dict[str, object]] = {}
    request_count = 0
    for query in queries:
        url = (
            "https://api.github.com/search/repositories?q="
            + quote(query, safe="")
            + "&sort=updated&order=desc&per_page="
            + str(min(limit, 20))
        )
        payload = _fetch_https(
            url, timeout_seconds=timeout_seconds, max_bytes=512_000
        )
        request_count += 1
        try:
            document = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("GitHub repository search returned invalid JSON.") from exc
        if not isinstance(document, dict) or not isinstance(document.get("items"), list):
            raise ValueError("GitHub repository search response has an invalid shape.")
        for item in document["items"]:
            if not isinstance(item, dict):
                continue
            full_name = item.get("full_name")
            html_url = item.get("html_url")
            if not isinstance(full_name, str) or not isinstance(html_url, str):
                continue
            license_data = item.get("license")
            spdx_id = (
                license_data.get("spdx_id")
                if isinstance(license_data, dict) else None
            )
            candidate = candidates.setdefault(
                full_name,
                {
                    "repository": full_name,
                    "repository_url": html_url,
                    "description": item.get("description"),
                    "default_branch": item.get("default_branch"),
                    "license_spdx_id": spdx_id,
                    "updated_at": item.get("updated_at"),
                    "pushed_at": item.get("pushed_at"),
                    "stars": item.get("stargazers_count"),
                    "matched_queries": [],
                    "candidate_status": "unreviewed_research_lead",
                },
            )
            matched = candidate["matched_queries"]
            if isinstance(matched, list) and query not in matched:
                matched.append(query)
    ordered = sorted(
        candidates.values(),
        key=lambda item: str(item.get("pushed_at") or ""),
        reverse=True,
    )[:limit]
    return {
        "queries": queries,
        "candidates": ordered,
        "candidate_count": len(ordered),
        "network_requests_performed": request_count,
        "source_downloaded": False,
        "source_executed": False,
        "applicability_confirmed": False,
        "review_required": True,
    }



def assess_poc_source_applicability(
    *,
    source_claims: dict[str, object],
    target_evidence: dict[str, object],
) -> dict[str, object]:
    """Compare operator-declared source claims with explicit target evidence.

    This is a deterministic evidence-coverage assessment, not a probability,
    exploitability verdict, or authorization decision. It never fetches or runs
    source code and never guesses product/version/platform facts.
    """
    if not isinstance(source_claims, dict) or not isinstance(target_evidence, dict):
        raise ValueError("Source claims and target evidence must be JSON objects.")

    fields = {
        "cve_ids": (30, lambda value: str(value).strip().upper()),
        "cwe_ids": (20, lambda value: str(value).strip().upper()),
        "products": (20, lambda value: " ".join(str(value).casefold().split())),
        "versions": (15, lambda value: str(value).strip().casefold()),
        "platforms": (10, lambda value: str(value).strip().casefold()),
        "prerequisites": (5, lambda value: " ".join(str(value).casefold().split())),
    }
    checks: list[dict[str, object]] = []
    matched_weight = 0
    declared_weight = 0
    conflicts: list[str] = []
    missing: list[str] = []

    for field, (weight, normalize) in fields.items():
        raw_claims = source_claims.get(field, [])
        raw_evidence = target_evidence.get(field, [])
        if not isinstance(raw_claims, list) or not isinstance(raw_evidence, list):
            raise ValueError(f"{field} claims and evidence must be arrays.")
        if len(raw_claims) > 100 or len(raw_evidence) > 100:
            raise ValueError(f"{field} claims and evidence are limited to 100 items.")
        claims = list(dict.fromkeys(normalize(item) for item in raw_claims if str(item).strip()))
        evidence = list(dict.fromkeys(
            normalize(item) for item in raw_evidence if str(item).strip()
        ))
        if any(len(item) > 512 for item in claims + evidence):
            raise ValueError(f"{field} values must not exceed 512 characters.")
        if not claims:
            checks.append({
                "field": field, "status": "not_declared", "weight": weight,
                "matched": [], "unmatched_claims": [],
                "summary": "The source has no explicit claims for this dimension.",
            })
            continue
        declared_weight += weight
        if not evidence:
            missing.append(field)
            checks.append({
                "field": field, "status": "missing_evidence", "weight": weight,
                "matched": [], "unmatched_claims": claims,
                "summary": "Target evidence is missing; applicability remains unknown.",
            })
            continue
        matched = sorted(set(claims) & set(evidence))
        unmatched = sorted(set(claims) - set(evidence))
        if matched and not unmatched:
            matched_weight += weight
            status = "matched"
            summary = "Every declared source claim matches supplied target evidence."
        elif matched:
            matched_weight += round(weight * len(matched) / len(claims))
            status = "partial_match"
            summary = "Some declared source claims match; other claims remain unresolved."
            missing.append(field)
        else:
            status = "conflict"
            conflicts.append(field)
            summary = "Declared source claims conflict with supplied target evidence."
        checks.append({
            "field": field, "status": status, "weight": weight,
            "matched": matched, "unmatched_claims": unmatched, "summary": summary,
        })

    score = round(100 * matched_weight / declared_weight) if declared_weight else 0
    if conflicts:
        status = "conflict"
    elif not declared_weight or missing:
        status = "insufficient_evidence" if not matched_weight else "partially_supported"
    else:
        status = "claims_match"
    return {
        "status": status,
        "evidence_coverage_score": score,
        "score_semantics": (
            "Matched weight among declared dimensions; not probability or exploitability."
        ),
        "checks": checks,
        "conflicts": conflicts,
        "missing_evidence": sorted(set(missing)),
        "applicability_confirmed": False,
        "exploitability_confirmed": False,
        "source_executed": False,
        "execution_authorized": False,
        "limitations": [
            "Only operator-declared source claims and supplied target evidence are compared.",
            "A match does not prove that the source is safe, effective, or exploitable.",
            (
                "Unspecified claims, version ranges, dependencies and runtime behavior "
                "are not inferred."
            ),
        ],
    }


def import_reviewed_public_poc_source(
    *,
    source_url: str,
    title: str,
    purpose: str,
    author: str,
    poc_type: str,
    source_review_acknowledged: bool,
    license_reviewed: bool,
    expected_source_sha256: str,
    expected_license_spdx_id: str,
    engagement_id: str | None = None,
    finding_id: str | None = None,
    cve_ids: list[str] | None = None,
    cwe_ids: list[str] | None = None,
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
) -> dict[str, object]:
    """Import a reviewed public source as an immutable PoC revision."""
    if source_review_acknowledged is not True:
        raise ValueError("Import requires explicit source review acknowledgement.")
    if license_reviewed is not True:
        raise ValueError("Import requires explicit license review acknowledgement.")
    if not re.fullmatch(r"[a-f0-9]{64}", expected_source_sha256):
        raise ValueError("Import requires the SHA-256 from the reviewed source snapshot.")
    if not expected_license_spdx_id.strip() or len(expected_license_spdx_id) > 128:
        raise ValueError("Import requires the SPDX identifier from the reviewed license snapshot.")
    if poc_type not in {"diagnostic", "exploit", "written"}:
        raise ValueError("PoC type must be diagnostic, exploit or written.")
    reviewed = inspect_public_poc_source(source_url, timeout_seconds=timeout_seconds)
    if reviewed["review"]["status"] == "failed":
        raise ValueError("Source failed syntax review and cannot be imported.")
    if reviewed["license"]["status"] != "identified":
        raise ValueError("Repository license is unknown; import is blocked until it is identified.")
    if reviewed["source_sha256"] != expected_source_sha256:
        raise ValueError("Source changed after review; inspect the new snapshot before importing.")
    if reviewed["license"]["spdx_id"] != expected_license_spdx_id:
        raise ValueError("Repository license changed after review; inspect it again before import.")
    from vre.poc_engine import create_poc, list_poc_revisions

    source = reviewed["source"]
    record = create_poc(
        title=title,
        purpose=purpose,
        origin="imported",
        poc_type=poc_type,
        language=str(source["language"]),
        source_code=str(reviewed["source_code"]),
        author=author,
        engagement_id=engagement_id,
        finding_id=finding_id,
        cve_ids=cve_ids or [],
        cwe_ids=cwe_ids or [],
        source_reference={
            "public_source": {
                key: value for key, value in source.items()
                if key != "network_requests_performed"
            },
            "source_sha256": reviewed["source_sha256"],
            "license": reviewed["license"],
            "review": reviewed["review"],
            "review_acknowledgements": {
                "source_reviewed": True,
                "license_reviewed": True,
                "reviewed_source_sha256": expected_source_sha256,
                "reviewed_license_spdx_id": expected_license_spdx_id,
                "reviewed_by": author,
                "reviewed_at": datetime.now(UTC).isoformat(),
            },
        },
    )
    revisions = list_poc_revisions(record.poc_id)
    revision = next(
        (
            item for item in revisions
            if getattr(item, "revision_number", None) == record.current_revision
        ),
        None,
    )
    if revision is None and len(revisions) == 1:
        # A single returned revision is unambiguous and keeps lightweight storage
        # adapters/mocks compatible without weakening the persisted identity check.
        revision = revisions[0]
    if revision is None:
        raise ValueError("The newly created PoC revision could not be retrieved.")
    return {
        "poc": record.model_dump(mode="json"),
        "revision": revision.model_dump(mode="json"),
        "review": reviewed["review"],
        "execution_performed": False,
    }
