from __future__ import annotations

import hashlib
import json
from types import SimpleNamespace

import pytest

from vre import poc_sources


def _mock_github(monkeypatch, *, source: bytes | None = None, license_id: str | None = "MIT"):
    payload = source or b"def check(value):\n    return value == 200\n"
    requests: list[str] = []

    def fetch(url: str, *, timeout_seconds: int, max_bytes: int) -> bytes:
        requests.append(url)
        assert 1 <= timeout_seconds <= 20
        if url.startswith("https://raw.githubusercontent.com/"):
            return payload
        if license_id is None:
            raise ValueError("GitHub source request returned HTTP 404.")
        return json.dumps({
            "path": "LICENSE",
            "html_url": "https://github.com/acme/demo/blob/main/LICENSE",
            "license": {"spdx_id": license_id, "name": license_id},
        }).encode("utf-8")

    monkeypatch.setattr(poc_sources, "_fetch_https", fetch)
    return requests


def test_inspect_public_github_source_returns_provenance_license_and_static_review(
    monkeypatch,
) -> None:
    source = b"def check(value):\n    return value == 200\n"
    requests = _mock_github(monkeypatch, source=source)
    result = poc_sources.inspect_public_poc_source(
        "https://github.com/acme/demo/blob/main/check.py"
    )

    assert result["source_code"] == source.decode()
    assert result["source_sha256"] == hashlib.sha256(source).hexdigest()
    assert result["source"]["raw_url"] == (
        "https://raw.githubusercontent.com/acme/demo/main/check.py"
    )
    assert result["source"]["repository"] == "demo"
    assert result["source"]["revision"] == "main"
    assert result["source"]["language"] == "python"
    assert result["license"]["spdx_id"] == "MIT"
    assert result["review"]["status"] == "review_required"
    assert result["review"]["source_executed"] is False
    assert result["review"]["applicability_confirmed"] is False
    assert len(requests) == 2


def test_source_review_reports_static_indicators(monkeypatch) -> None:
    _mock_github(
        monkeypatch,
        source=b"import subprocess\nsubprocess.run(['id'])\n",
    )
    result = poc_sources.inspect_public_poc_source(
        "https://raw.githubusercontent.com/acme/demo/main/check.py"
    )
    checks = {item["check_id"]: item for item in result["review"]["checks"]}
    assert checks["syntax"]["status"] == "passed"
    assert checks["static_indicators"]["status"] == "warning"
    assert "Process execution" in checks["static_indicators"]["details"]


@pytest.mark.parametrize(
    "url",
    [
        "http://github.com/acme/demo/blob/main/check.py",
        "https://user:pass@github.com/acme/demo/blob/main/check.py",
        "https://github.com/acme/demo/tree/main/check.py",
        "https://github.com.evil.example/acme/demo/blob/main/check.py",
        "https://github.com/acme/demo/blob/main/../../etc/passwd.py",
        "https://github.com/acme/demo/blob/main/check.txt",
    ],
)
def test_source_review_rejects_non_allowlisted_or_unsupported_urls(url: str) -> None:
    with pytest.raises(ValueError):
        poc_sources._canonicalize_source_url(url)


def test_source_review_rejects_invalid_timeout_and_binary_content(monkeypatch) -> None:
    with pytest.raises(ValueError, match="timeout"):
        poc_sources.inspect_public_poc_source(
            "https://github.com/acme/demo/blob/main/check.py",
            timeout_seconds=21,
        )
    _mock_github(monkeypatch, source=b"\xff\x00")
    with pytest.raises(ValueError, match="UTF-8"):
        poc_sources.inspect_public_poc_source(
            "https://github.com/acme/demo/blob/main/check.py"
        )


def test_public_source_import_requires_review_acknowledgements() -> None:
    with pytest.raises(ValueError, match="source review acknowledgement"):
        poc_sources.import_reviewed_public_poc_source(
            source_url="https://github.com/acme/demo/blob/main/check.py",
            title="Imported check", purpose="Review an upstream diagnostic.",
            author="operator", poc_type="diagnostic",
            source_review_acknowledged=False, license_reviewed=True,
            expected_source_sha256="a" * 64, expected_license_spdx_id="MIT",
        )


def test_public_source_import_requires_identified_license(monkeypatch) -> None:
    _mock_github(monkeypatch, license_id=None)
    with pytest.raises(ValueError, match="license is unknown"):
        poc_sources.import_reviewed_public_poc_source(
            source_url="https://github.com/acme/demo/blob/main/check.py",
            title="Imported check", purpose="Review an upstream diagnostic.",
            author="operator", poc_type="diagnostic",
            source_review_acknowledged=True, license_reviewed=True,
            expected_source_sha256="a" * 64, expected_license_spdx_id="MIT",
        )


def test_public_source_import_persists_immutable_provenance(monkeypatch) -> None:
    _mock_github(monkeypatch)
    captured = {}
    record = SimpleNamespace(
        poc_id="poc-1", current_revision=1,
        model_dump=lambda **_kwargs: {"poc_id": "poc-1", "origin": "imported"},
    )
    revision = SimpleNamespace(model_dump=lambda **_kwargs: {
        "revision_number": 1, "source_sha256": "a" * 64,
    })
    from vre import poc_engine
    monkeypatch.setattr(
        poc_engine, "create_poc", lambda **kwargs: captured.update(kwargs) or record
    )
    monkeypatch.setattr(poc_engine, "list_poc_revisions", lambda _poc_id: [revision])
    expected_hash = hashlib.sha256(
        b"def check(value):\n    return value == 200\n"
    ).hexdigest()
    result = poc_sources.import_reviewed_public_poc_source(
        source_url="https://github.com/acme/demo/blob/main/check.py",
        title="Imported check", purpose="Review an upstream diagnostic.",
        author="operator", poc_type="diagnostic",
        source_review_acknowledged=True, license_reviewed=True,
        expected_source_sha256=expected_hash, expected_license_spdx_id="MIT",
    )
    assert result["poc"]["origin"] == "imported"
    assert result["execution_performed"] is False
    assert captured["origin"] == "imported"
    assert captured["poc_type"] == "diagnostic"
    assert captured["source_reference"]["license"]["spdx_id"] == "MIT"
    acknowledgements = captured["source_reference"]["review_acknowledgements"]
    assert acknowledgements["license_reviewed"] is True
    assert acknowledgements["reviewed_source_sha256"] == expected_hash
    assert acknowledgements["reviewed_license_spdx_id"] == "MIT"


def test_public_source_import_rejects_source_changed_since_review(monkeypatch) -> None:
    reviewed = {
        "source_code": "def check(): return True", "source_sha256": "b" * 64,
        "source": {"language": "python"},
        "license": {"status": "identified", "spdx_id": "MIT"},
        "review": {"status": "review_required"},
    }
    monkeypatch.setattr(
        poc_sources, "inspect_public_poc_source", lambda *args, **kwargs: reviewed
    )
    with pytest.raises(ValueError, match="Source changed after review"):
        poc_sources.import_reviewed_public_poc_source(
            source_url="https://github.com/acme/demo/blob/main/check.py",
            title="Imported check", purpose="Review upstream source.", author="operator",
            poc_type="diagnostic", source_review_acknowledged=True, license_reviewed=True,
            expected_source_sha256="a" * 64, expected_license_spdx_id="MIT",
        )


def test_public_repository_search_deduplicates_unverified_research_leads(monkeypatch) -> None:
    requests = []

    def fetch(url: str, *, timeout_seconds: int, max_bytes: int) -> bytes:
        requests.append(url)
        assert 1 <= timeout_seconds <= 20
        return json.dumps({
            "items": [
                {
                    "full_name": "acme/security-poc",
                    "html_url": "https://github.com/acme/security-poc",
                    "description": "Research test cases",
                    "default_branch": "main",
                    "license": {"spdx_id": "MIT"},
                    "updated_at": "2026-12-01T00:00:00Z",
                    "pushed_at": "2026-12-02T00:00:00Z",
                    "stargazers_count": 12,
                }
            ]
        }).encode("utf-8")

    monkeypatch.setattr(poc_sources, "_fetch_https", fetch)
    result = poc_sources.search_public_poc_repositories(
        cve_ids=["CVE-2025-1234"],
        cwe_ids=["CWE-79"],
        terms=["OpenSSL"],
        limit=10,
    )

    assert len(requests) == 3
    assert result["candidate_count"] == 1
    assert result["network_requests_performed"] == 3
    assert result["source_downloaded"] is False
    assert result["source_executed"] is False
    assert result["applicability_confirmed"] is False
    candidate = result["candidates"][0]
    assert candidate["repository"] == "acme/security-poc"
    assert candidate["license_spdx_id"] == "MIT"
    assert candidate["candidate_status"] == "unreviewed_research_lead"
    assert len(candidate["matched_queries"]) == 3


def test_public_repository_search_validates_identifiers_and_bounds() -> None:
    with pytest.raises(ValueError, match="valid CVE"):
        poc_sources.search_public_poc_repositories(cve_ids=["not-a-cve"])
    with pytest.raises(ValueError, match="plain-text terms"):
        poc_sources.search_public_poc_repositories(terms=["owner:someone"])
    with pytest.raises(ValueError, match="at least one"):
        poc_sources.search_public_poc_repositories()



def test_source_applicability_matches_only_explicit_claims() -> None:
    from vre.poc_sources import assess_poc_source_applicability

    result = assess_poc_source_applicability(
        source_claims={
            "cve_ids": ["CVE-2025-12345"],
            "products": ["Example Server"],
            "versions": ["2.4.1"],
            "platforms": ["Linux"],
            "prerequisites": ["authenticated user"],
        },
        target_evidence={
            "cve_ids": ["CVE-2025-12345"],
            "products": ["example server"],
            "versions": ["2.4.1"],
            "platforms": ["linux"],
            "prerequisites": ["authenticated user"],
        },
    )
    assert result["status"] == "claims_match"
    assert result["evidence_coverage_score"] == 100
    assert result["applicability_confirmed"] is False
    assert result["exploitability_confirmed"] is False
    assert result["source_executed"] is False


def test_source_applicability_preserves_missing_and_conflicting_evidence() -> None:
    from vre.poc_sources import assess_poc_source_applicability

    result = assess_poc_source_applicability(
        source_claims={
            "cve_ids": ["CVE-2025-12345"],
            "products": ["Example Server"],
            "versions": ["2.4.1"],
            "platforms": ["Linux"],
        },
        target_evidence={
            "cve_ids": ["CVE-2025-12345"],
            "products": ["Different Server"],
            "versions": [],
            "platforms": ["Linux"],
        },
    )
    assert result["status"] == "conflict"
    assert result["conflicts"] == ["products"]
    assert result["missing_evidence"] == ["versions"]
    assert result["applicability_confirmed"] is False


def test_source_applicability_never_invents_a_score_without_claims() -> None:
    from vre.poc_sources import assess_poc_source_applicability

    result = assess_poc_source_applicability(source_claims={}, target_evidence={})
    assert result["status"] == "insufficient_evidence"
    assert result["evidence_coverage_score"] == 0
    assert result["score_semantics"].startswith("Matched weight")
    assert result["missing_evidence"] == []


@pytest.mark.parametrize(
    ("source_claims", "target_evidence"),
    [
        ({"cve_ids": "CVE-2025-12345"}, {"cve_ids": []}),
        ({"products": ["x" * 513]}, {"products": ["x"]}),
        ({"platforms": ["Linux"] * 101}, {"platforms": ["Linux"]}),
    ],
)
def test_source_applicability_rejects_malformed_or_unbounded_inputs(
    source_claims: dict[str, object], target_evidence: dict[str, object]
) -> None:
    from vre.poc_sources import assess_poc_source_applicability

    with pytest.raises(ValueError):
        assess_poc_source_applicability(
            source_claims=source_claims, target_evidence=target_evidence
        )


@pytest.mark.parametrize(
    ("language", "source", "category"),
    [
        ("powershell", "Invoke-Expression $payload", "dynamic_code"),
        ("bash", "rm -rf /tmp/test", "destructive_filesystem"),
        ("javascript", "child_process.execSync(1)", "process_execution"),
        ("php", "shell_exec(1);", "process_execution"),
        ("java", "new ProcessBuilder(1)", "process_execution"),
        ("go", "exec.Command(1)", "process_execution"),
        ("csharp", "Process.Start(1)", "process_execution"),
    ],
)
def test_source_behavior_review_reports_language_specific_indicators(
    language: str, source: str, category: str
) -> None:
    from vre.poc_source_analysis import analyze_source_behavior

    result = analyze_source_behavior(source, language)
    assert result["status"] == "warning"
    assert result["source_executed"] is False
    assert any(item["category"] == category for item in result["findings"])


def test_source_behavior_review_is_bounded_and_unknown_languages_are_not_run() -> None:
    from vre.poc_source_analysis import analyze_source_behavior

    result = analyze_source_behavior(("eval(x)\n") * 150, "python")
    assert len(result["findings"]) <= 100
    assert result["truncated"] is True
    unknown = analyze_source_behavior("run payload", "unknown")
    assert unknown["status"] == "not_run"
    assert unknown["findings"] == []



def test_public_source_import_rejects_license_changed_since_review(monkeypatch) -> None:
    reviewed = {
        "source_code": "def check(): return True",
        "source_sha256": "a" * 64,
        "source": {"language": "python"},
        "license": {"status": "identified", "spdx_id": "BSD-3-Clause"},
        "review": {"status": "review_required"},
    }
    monkeypatch.setattr(
        poc_sources, "inspect_public_poc_source", lambda *args, **kwargs: reviewed
    )
    with pytest.raises(ValueError, match="license changed after review"):
        poc_sources.import_reviewed_public_poc_source(
            source_url="https://github.com/acme/demo/blob/main/check.py",
            title="Imported check", purpose="Review upstream source.", author="operator",
            poc_type="diagnostic", source_review_acknowledged=True, license_reviewed=True,
            expected_source_sha256="a" * 64, expected_license_spdx_id="MIT",
        )
