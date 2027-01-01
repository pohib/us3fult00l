from __future__ import annotations

import ast

import pytest

from vre.poc_generation import build_diagnostic_poc_source


def test_http_status_generator_is_deterministic_and_does_not_contact_target() -> None:
    first = build_diagnostic_poc_source(template="http_status", expected_status=204)
    second = build_diagnostic_poc_source(template="http_status", expected_status=204)
    assert first["source_code"] == second["source_code"]
    ast.parse(first["source_code"])
    assert first["generator_version"] == "1.2.0"
    assert first["validation_contract"]["max_impact"] == "low_impact"
    assert first["usage_guide"]["invocation"].startswith("python generated_poc.py")
    assert "full response body" in first["usage_guide"]["limitations"][1].lower()
    assert "urlopen" not in first["source_code"]
    assert "opener.open" in first["source_code"]
    assert "redirect_request" in first["source_code"]


def test_http_header_and_body_templates_require_specific_parameters() -> None:
    with pytest.raises(ValueError, match="header name"):
        build_diagnostic_poc_source(template="http_header")
    header = build_diagnostic_poc_source(
        template="http_header", header_name="X-Environment", header_value="staging"
    )
    assert "X-Environment" in header["source_code"]
    with pytest.raises(ValueError, match="Body marker"):
        build_diagnostic_poc_source(template="http_body_marker")
    body = build_diagnostic_poc_source(
        template="http_body_marker", body_marker="diagnostic-token"
    )
    assert "diagnostic-token" in body["source_code"]


def test_diagnostic_generator_rejects_invalid_bounds_and_header_injection() -> None:
    with pytest.raises(ValueError, match="positive integer"):
        build_diagnostic_poc_source(template="http_status", timeout_seconds=0)
    long_timeout = build_diagnostic_poc_source(
        template="http_status", timeout_seconds=900
    )
    assert long_timeout["parameters"]["timeout_seconds"] == 900
    with pytest.raises(ValueError, match="line breaks"):
        build_diagnostic_poc_source(
            template="http_header", header_name="X-Test", header_value="ok\r\nInjected: yes"
        )
    with pytest.raises(ValueError, match="Unsupported"):
        build_diagnostic_poc_source(template="shell")  # type: ignore[arg-type]


def test_cwe79_reflected_marker_template_requires_context_and_never_executes_browser_code() -> None:
    with pytest.raises(ValueError, match="CWE-79"):
        build_diagnostic_poc_source(
            template="http_reflected_marker",
            parameter_name="q",
            cwe_ids=[],
        )
    with pytest.raises(ValueError, match="query parameter"):
        build_diagnostic_poc_source(
            template="http_reflected_marker",
            parameter_name="bad parameter",
            cwe_ids=["CWE-79"],
        )
    generated = build_diagnostic_poc_source(
        template="http_reflected_marker",
        parameter_name="search",
        reflection_marker="APTT_REFLECT_<tag>_END",
        cwe_ids=["CWE-79"],
    )
    source = generated["source_code"]
    ast.parse(source)
    assert "parse_qsl" in source
    assert 'if key != EXPECTED["parameter"]' in source
    assert "urlencode" in source
    assert "raw_reflection_observed" in source
    assert "escaped_reflection_observed" in source
    assert "html.escape" in source
    assert "exec(" not in source
    assert generated["validation_contract"]["weakness_context"]["cwe_ids"] == ["CWE-79"]
    assert "not XSS confirmation" in generated["usage_guide"]["expected_output"]
    assert generated["parameters"]["parameter_name"] == "search"


@pytest.mark.parametrize(
    ("template", "cwe_ids", "expected_signal"),
    [
        ("http_security_headers", ["CWE-693"], "security_headers_missing"),
        ("http_cookie_flags", ["CWE-614"], "cookie_flags_missing"),
        ("http_cors_origin", ["CWE-942"], "permissive_origin_policy_observed"),
    ],
)
def test_security_diagnostic_templates_are_cwe_bound_and_non_executing(
    template: str, cwe_ids: list[str], expected_signal: str
) -> None:
    generated = build_diagnostic_poc_source(template=template, cwe_ids=cwe_ids)
    source = generated["source_code"]
    ast.parse(source)
    assert expected_signal in source
    assert "urllib.request" in source
    assert "NoRedirect" in source
    assert "body = response.read()" in source
    assert generated["validation_contract"]["weakness_context"]["cwe_ids"] == cwe_ids
    assert generated["execution_note"].find("not executed by APTT") >= 0
    assert generated["validation_contract"]["max_impact"] == "low_impact"
    assert generated["usage_guide"]["prerequisites"]


@pytest.mark.parametrize(
    ("template", "cwe_ids"),
    [
        ("http_security_headers", []),
        ("http_cookie_flags", ["CWE-79"]),
        ("http_cors_origin", ["CWE-79"]),
    ],
)
def test_security_diagnostic_templates_reject_unrelated_cwe_context(
    template: str, cwe_ids: list[str]
) -> None:
    with pytest.raises(ValueError, match="requires one of these CWE"):
        build_diagnostic_poc_source(template=template, cwe_ids=cwe_ids)


def test_exploit_generator_creates_editable_request_harness_without_target_activity() -> None:
    from vre.poc_generation import build_exploit_poc_scaffold

    generated = build_exploit_poc_scaffold(
        cve_ids=["CVE-2025-1234"],
        cwe_ids=["CWE-79"],
    )
    source = generated["source_code"]
    ast.parse(source)
    assert generated["generator"] == "aptt-exploit-http"
    assert generated["template"] == "http_request_exploit"
    assert "urlopen" in source
    assert '"--method", default="GET"' in source
    assert "--header" in source
    assert "--authorization-env" in source
    assert "--body-file" in source
    assert "--expect-status" in source
    assert "--expect-marker" in source
    assert "NotImplementedError" not in source
    assert "GET-only" in source
    assert generated["validation_contract"]["weakness_context"]["cve_ids"] == [
        "CVE-2025-1234"
    ]
    assert generated["validation_contract"]["weakness_context"]["cwe_ids"] == ["CWE-79"]
    assert generated["validation_contract"]["weakness_context"]["template"] == (
        "http_request_exploit"
    )
    assert generated["validation_contract"]["weakness_context"]["purpose"]
    assert generated["execution_performed"] is False
    assert generated["network_requests_performed"] == 0
    assert "operator-selected HTTP methods" in generated["execution_note"]


def test_vulnerability_templates_are_specific_to_each_cwe_and_cve() -> None:
    import ast
    import json

    from vre.poc_generation import build_vulnerability_poc_template

    cwe = build_vulnerability_poc_template(cwe_profile={
        "cwe_id": "CWE-79",
        "template_id": "cwe_79",
        "label": "Cross-site scripting",
        "domain": "web_application",
        "catalog_status": "curated",
        "validation_guidance": "Compare raw and encoded reflection.",
    })
    cve = build_vulnerability_poc_template(cve_candidate={
        "cve_id": "CVE-2025-12345",
        "description": "A test vulnerability in Example Server.",
        "severity": "high",
        "cvss_score": 8.1,
        "affected": "affected",
        "poc_references": [{"url": "https://example.test/advisory"}],
    })
    assert cwe["template"] == "cwe_79"
    assert cve["template"] == "cve_2025_12345"
    assert "response.read()" in cwe["source_code"]
    assert "response.read()" in cve["source_code"]
    ast.parse(cwe["source_code"])
    ast.parse(cve["source_code"])
    def embedded_profile(source: str) -> dict[str, object]:
        assignment = next(
            item for item in ast.parse(source).body
            if isinstance(item, ast.Assign)
            and any(isinstance(target, ast.Name) and target.id == "PROFILE"
                    for target in item.targets)
        )
        return json.loads(ast.literal_eval(assignment.value.args[0]))

    assert embedded_profile(cwe["source_code"])["cwe"]["cwe_id"] == "CWE-79"
    assert embedded_profile(cve["source_code"])["cve"]["cve_id"] == "CVE-2025-12345"
    cwe_profile = embedded_profile(cwe["source_code"])
    cve_profile = embedded_profile(cve["source_code"])
    assert cwe_profile["cwe"]["cwe_id"] == "CWE-79"
    assert cwe_profile["test_plan"]["title"] == "Cross-site scripting"
    assert "Compare raw and encoded reflection." in cwe_profile["test_plan"]["objective"]
    assert cve_profile["test_plan"]["title"] == "Reproduction plan for CVE-2025-12345"
    assert cve_profile["test_plan"]["affected"] == "affected"
    assert cve_profile["test_plan"]["cvss_score"] == 8.1
    assert cve_profile["test_plan"]["references"] == ["https://example.test/advisory"]
    assert "--show-plan" in cwe["source_code"]
    assert 'if args.show_plan:' in cwe["source_code"]
    assert cwe["validation_contract"]["test_plan"]["title"] == "Cross-site scripting"
    assert cwe["validation_contract"]["timeout_seconds"] == 10

    import subprocess
    import sys

    inspected = subprocess.run(
        [sys.executable, "-c", cwe["source_code"], "--show-plan"],
        capture_output=True,
        text=True,
        check=True,
    )
    displayed_plan = json.loads(inspected.stdout)
    assert displayed_plan["test_plan"]["title"] == "Cross-site scripting"
    assert cve["validation_contract"]["timeout_seconds"] == 10
    assert cve["validation_contract"]["weakness_context"]["cve"]["description"] == (
        "A test vulnerability in Example Server."
    )
    assert cve["validation_contract"]["weakness_context"]["cve"]["references"] == [
        "https://example.test/advisory"
    ]
    assert cve["execution_performed"] is False
    assert cve["network_requests_performed"] == 0


def test_exploit_generator_embeds_full_finding_context_in_editable_source() -> None:
    import json

    from vre.poc_generation import build_exploit_poc_scaffold

    generated = build_exploit_poc_scaffold(
        cwe_ids=["CWE-639"],
        finding_context={
            "finding": {
                "finding_id": "finding-639",
                "title": "Cross-account object access",
                "description": "A second principal can access another owner's object.",
                "host": "app.lab",
                "port": 443,
            },
            "source_report": {"report_id": 17, "source_sha256": "a" * 64},
            "evidence_refs": ["report:17", "artifact:request-1"],
            "missing_context": ["Confirm exact product version."],
            "generation_guidance": {
                "required_evidence_review": ["Identify owner and alternate principals."],
                "finding_bound": True
            },
        },
    )
    source = generated["source_code"]
    ast.parse(source)
    module = ast.parse(source)
    profile_assignment = next(
        node for node in module.body
        if isinstance(node, ast.Assign)
        and any(isinstance(target, ast.Name) and target.id == "PROFILE"
                for target in node.targets)
    )
    profile_call = profile_assignment.value
    assert isinstance(profile_call, ast.Call)
    profile = json.loads(ast.literal_eval(profile_call.args[0]))
    finding = profile["finding_context"]["finding"]

    assert finding["finding_id"] == "finding-639"
    assert finding["title"] == "Cross-account object access"
    assert "another owner's object" in finding["description"]
    assert profile["finding_context"]["source_report"]["report_id"] == 17
    assert profile["finding_context"]["evidence_refs"] == [
        "report:17", "artifact:request-1"
    ]
    assert profile["finding_context"]["missing_context"] == [
        "Confirm exact product version."
    ]


def test_cwe639_gets_editable_multi_principal_authorization_harness() -> None:
    from vre.poc_generation import build_exploit_poc_scaffold

    generated = build_exploit_poc_scaffold(cwe_ids=["CWE-639"])
    source = generated["source_code"]
    ast.parse(source)
    assert generated["template"] == "http_authorization_matrix"
    assert generated["validation_contract"]["weakness_context"]["cwe_ids"] == ["CWE-639"]
    assert "--principal" in source
    assert "--object-id" in source
    assert "--method" in source
    assert "Any HTTP method" in source
    assert "--body-file" in source
    assert "response_equal_to_baseline" in source
    assert "differential_observed" in source
    assert generated["validation_contract"]["max_impact"] == "operator_configured"
    assert generated["execution_performed"] is False
    assert generated["network_requests_performed"] == 0


def test_cwe863_gets_editable_multi_principal_authorization_harness() -> None:
    from vre.poc_generation import build_exploit_poc_scaffold

    generated = build_exploit_poc_scaffold(cwe_ids=["CWE-863"])
    ast.parse(generated["source_code"])
    assert generated["template"] == "http_authorization_matrix"
    assert generated["validation_contract"]["weakness_context"]["cwe_ids"] == ["CWE-863"]
    assert "--principal" in generated["source_code"]
    assert "--method" in generated["source_code"]
    assert "--body" in generated["source_code"]
    assert "--header" in generated["source_code"]
    assert generated["execution_performed"] is False
    assert generated["network_requests_performed"] == 0


def test_authorization_matrix_harness_runs_arbitrary_method_for_multiple_principals(
    tmp_path,
) -> None:
    import json
    import os
    import subprocess
    import sys
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    from vre.poc_generation import build_exploit_poc_scaffold

    generated = build_exploit_poc_scaffold(cwe_ids=["CWE-639"])
    source_path = tmp_path / "authorization_poc.py"
    source_path.write_text(generated["source_code"], encoding="utf-8")
    body_path = tmp_path / "request.json"
    body_path.write_text(
        '{"object":"{object_id}","actor":"{principal}"}', encoding="utf-8"
    )
    observed = []

    class Handler(BaseHTTPRequestHandler):
        def do_PATCH(self):
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length)
            principal = self.headers.get("Authorization", "")
            observed.append({
                "method": self.command,
                "path": self.path,
                "principal": principal,
                "header_label": self.headers.get("X-Principal", ""),
                "body": body.decode("utf-8"),
            })
            response = json.dumps({
                "principal": principal,
                "path": self.path,
                "body": body.decode("utf-8"),
            }).encode("utf-8")
            self.send_response(200 if principal == "owner-token" else 403)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(response)))
            self.end_headers()
            self.wfile.write(response)

        def log_message(self, *_args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        result = subprocess.run(
            [
                sys.executable,
                str(source_path),
                "--url",
                f"http://127.0.0.1:{server.server_port}/objects/{{object_id}}",
                "--method",
                "PATCH",
                "--header",
                "X-Principal: {principal}",
                "--principal",
                "owner=APTT_OWNER_TOKEN",
                "--principal",
                "other=APTT_OTHER_TOKEN",
                "--object-id",
                "record-7",
                "--body-file",
                str(body_path),
                "--expect-status-for",
                "owner=200",
                "--expect-status-for",
                "other=403",
                "--expect-marker-for",
                "owner=owner-token",
                "--expect-marker-for",
                "other=other-token",
                "--expect-marker",
                "record-7",
                "--timeout",
                "3",
            ],
            env={
                **os.environ,
                "APTT_OWNER_TOKEN": "owner-token",
                "APTT_OTHER_TOKEN": "other-token",
            },
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    finally:
        server.shutdown()
        thread.join(timeout=3)
        server.server_close()

    assert result.returncode == 0, result.stderr + result.stdout
    payload = json.loads(result.stdout)
    assert payload["template"] == "http_authorization_matrix"
    assert payload["outcome"] == "checks_matched"
    assert payload["comparison"]["differential_observed"] is True
    assert [item["principal"] for item in payload["principal_results"]] == [
        "owner", "other"
    ]
    assert len(observed) == 2
    assert {item["method"] for item in observed} == {"PATCH"}
    assert {item["principal"] for item in observed} == {
        "owner-token", "other-token"
    }
    assert [item["http_status"] for item in payload["principal_results"]] == [200, 403]
    assert [
        item["checks"]["expected_statuses"]
        for item in payload["principal_results"]
    ] == [[200], [403]]
    assert [
        item["checks"]["expected_markers"]
        for item in payload["principal_results"]
    ] == [
        {"record-7": True, "owner-token": True},
        {"record-7": True, "other-token": True},
    ]
    assert {item["header_label"] for item in observed} == {"owner", "other"}
    assert all("/objects/record-7" in item["path"] for item in observed)
    assert all("record-7" in item["body"] for item in observed)


def test_vulnerability_template_exposes_identifier_specific_plan_without_network_access():
    import ast

    from vre.poc_generation import build_vulnerability_poc_template

    profile = {
        "cwe_id": "CWE-639",
        "template_id": "cwe_639",
        "label": "Authorization bypass through user-controlled object key",
        "domain": "web_api",
        "catalog_status": "curated",
        "validation_guidance": (
            "Compare access to a synthetic object under two distinct test principals."
        ),
        "required_evidence": [
            "two principals with distinct object ownership",
            "same object request under both principals",
        ],
    }
    generated = build_vulnerability_poc_template(cwe_profile=profile)
    source = generated["source_code"]
    ast.parse(source)

    assert "two principals with distinct object ownership" in source
    assert "Define a positive reproduction and a negative control" in source
    assert "--show-plan" in source
    assert "if args.show_plan:" in source
    assert generated["validation_contract"]["test_plan"]["domain"] == "web_api"
    assert generated["validation_contract"]["test_plan"]["required_evidence"] == (
        profile["required_evidence"]
    )
    assert generated["execution_performed"] is False
    assert generated["network_requests_performed"] == 0


def test_cve_template_preserves_advisory_evidence_and_exploitation_metadata():
    from vre.poc_generation import build_vulnerability_poc_template

    generated = build_vulnerability_poc_template(cve_candidate={
        "cve_id": "CVE-2025-98765",
        "description": "A test issue in Example Server.",
        "affected": "affected",
        "severity": "critical",
        "cvss_score": 9.8,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "kev": True,
        "public_poc": True,
        "poc_validated": False,
        "exploitation_status": "known_exploited",
        "confidence": "high",
        "component_applicability": [{
            "status": "candidate_match",
            "assessment_scope": "component_vulnerable_cpe_criterion_only",
            "host_applicability": "unknown",
            "reason": "nvd_vulnerable_cpe_criterion_matched",
            "component": {"name": "Example Server", "version": "1.5"},
            "matched_vulnerable_criteria": [{
                "criteria": "cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*",
                "target_cpe": "cpe:2.3:a:vendor:product:1.5:*:*:*:*:*:*:*",
            }],
            "indeterminate_vulnerable_criteria": [],
        }],
        "runtime_container_applicability": [{
            "container_asset_id": "container-a",
            "status": "candidate_match",
            "configuration_result": "satisfied",
            "host_applicability": "unknown",
            "runtime_relationship_ids": ["runtime-edge-a"],
        }],
        "published": "2025-01-01",
        "last_modified": "2025-02-01",
        "poc_references": [{"url": "https://example.test/source"}],
    })
    plan = generated["validation_contract"]["test_plan"]
    assert plan["affected"] == "affected"
    assert plan["kev"] is True
    assert plan["exploitation_status"] == "known_exploited"
    assert plan["confidence"] == "high"
    assert plan["references"] == ["https://example.test/source"]
    assert plan["component_applicability"][0]["status"] == "candidate_match"
    assert plan["component_applicability"][0]["host_applicability"] == "unknown"
    assert plan["runtime_container_applicability"][0]["status"] == "candidate_match"
    assert plan["runtime_container_applicability"][0]["runtime_relationship_ids"] == [
        "runtime-edge-a"
    ]
    embedded_component = (
        generated["validation_contract"]["weakness_context"]["cve"]
        ["component_applicability"][0]
    )
    assert embedded_component["component"]["name"] == "Example Server"
    embedded_runtime = (
        generated["validation_contract"]["weakness_context"]["cve"]
        ["runtime_container_applicability"][0]
    )
    assert embedded_runtime["container_asset_id"] == "container-a"
    assert embedded_runtime["host_applicability"] == "unknown"
    assert generated["source_code"].count("CVE-2025-98765") >= 1


def test_every_curated_cwe_gets_a_distinct_embedded_reproduction_plan():
    from vre.cwe_intelligence import _RULES, cwe_template_profiles
    from vre.poc_generation import build_vulnerability_poc_template

    profiles = cwe_template_profiles([rule.cwe_id for rule in _RULES])
    generated_sources = set()
    assert len(profiles) == len(_RULES)

    for profile in profiles:
        generated = build_vulnerability_poc_template(cwe_profile=profile)
        plan = generated["validation_contract"]["test_plan"]
        assert plan["title"] == profile["label"]
        assert plan["domain"] == profile["domain"]
        assert plan["objective"] == profile["validation_guidance"]
        assert plan["required_evidence"] == profile["required_evidence"]
        assert profile["cwe_id"] in generated["source_code"]
        generated_sources.add(generated["source_code"])

    assert len(generated_sources) == len(profiles)


def test_authorization_harness_rejects_expectations_for_unknown_principals(tmp_path):
    import subprocess
    import sys

    from vre.poc_generation import build_exploit_poc_scaffold

    generated = build_exploit_poc_scaffold(cwe_ids=["CWE-639"])
    source_path = tmp_path / "authorization_poc.py"
    source_path.write_text(generated["source_code"], encoding="utf-8")
    result = subprocess.run(
        [
            sys.executable,
            str(source_path),
            "--url",
            "https://example.test/objects/1",
            "--expect-status-for",
            "missing-user=403",
        ],
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 2
    assert "unknown principals: missing-user" in result.stderr


def test_authorization_harness_rejects_duplicate_principal_labels(tmp_path):
    import os
    import subprocess
    import sys

    from vre.poc_generation import build_exploit_poc_scaffold

    generated = build_exploit_poc_scaffold(cwe_ids=["CWE-639"])
    source_path = tmp_path / "authorization_poc.py"
    source_path.write_text(generated["source_code"], encoding="utf-8")
    environment = os.environ | {
        "APTT_OWNER_ONE": "owner-one",
        "APTT_OWNER_TWO": "owner-two",
    }
    result = subprocess.run(
        [
            sys.executable,
            str(source_path),
            "--url",
            "http://127.0.0.1:1/objects/1",
            "--principal",
            "owner=APTT_OWNER_ONE",
            "--principal",
            "owner=APTT_OWNER_TWO",
        ],
        capture_output=True,
        text=True,
        env=environment,
        check=False,
    )

    assert result.returncode == 2
    assert "--principal labels must be unique" in result.stderr


def test_cve_applicability_respects_inclusive_introduced_and_exclusive_fixed_bounds():
    from vre.poc_generation import assess_cve_applicability

    candidate = {
        "affected_products": [{
            "vendor": "Example",
            "product": "Server",
            "versions": [{"introduced": "2.1", "fixed": "2.4"}],
        }]
    }
    observed = {"vendor": "Example", "product": "Server", "version": "2.3.9"}
    assert assess_cve_applicability(
        candidate=candidate,
        observed_component=observed,
    )["status"] == "affected"
    assert assess_cve_applicability(
        candidate=candidate,
        observed_component={**observed, "version": "2.4"},
    )["status"] == "not_affected"
    assert assess_cve_applicability(
        candidate=candidate,
        observed_component={**observed, "version": "2.0.9"},
    )["status"] == "not_affected"


def test_cve_applicability_returns_unknown_for_incomplete_or_vendor_specific_versions():
    from vre.poc_generation import assess_cve_applicability

    candidate = {
        "affected_products": [{
            "vendor": "Example",
            "product": "Server",
            "versions": [{"introduced": "1.0", "fixed": "2.0"}],
        }]
    }
    incomplete = assess_cve_applicability(
        candidate=candidate,
        observed_component={"vendor": "Example", "product": "Server"},
    )
    unsupported = assess_cve_applicability(
        candidate=candidate,
        observed_component={
            "vendor": "Example",
            "product": "Server",
            "version": "2.0-ubuntu1",
        },
    )
    no_ranges = assess_cve_applicability(
        candidate={
            "affected_products": [{"vendor": "Example", "product": "Server"}]
        },
        observed_component={
            "vendor": "Example",
            "product": "Server",
            "version": "1.5",
        },
    )
    assert incomplete["status"] == "unknown"
    assert unsupported["status"] == "unknown"
    assert no_ranges["status"] == "unknown"


def test_cve_applicability_accounts_for_platform_and_embeds_result_in_template():
    import ast
    import json

    from vre.poc_generation import (
        assess_cve_applicability,
        build_vulnerability_poc_template,
    )

    candidate = {
        "affected_products": [{
            "vendor": "Example",
            "product": "Server",
            "platform": "linux",
            "versions": [{"introduced": "1.0", "last_affected": "3.0"}],
        }]
    }
    observed = {
        "vendor": "Example",
        "product": "Server",
        "version": "2.0",
        "platform": "windows",
    }
    assert assess_cve_applicability(
        candidate=candidate,
        observed_component=observed,
    )["status"] == "not_affected"

    generated = build_vulnerability_poc_template(
        cve_candidate={
            "cve_id": "CVE-2026-12345",
            "affected": "unknown",
            "affected_products": [{
                "vendor": "Example",
                "product": "Server",
                "versions": [{"introduced": "1.0", "fixed": "2.0"}],
            }],
            "observed_component": {
                "vendor": "Example",
                "product": "Server",
                "version": "1.5",
            },
        }
    )
    module = ast.parse(generated["source_code"])
    assignment = next(
        node
        for node in module.body
        if isinstance(node, ast.Assign)
        and any(
            isinstance(target, ast.Name) and target.id == "PROFILE"
            for target in node.targets
        )
    )
    profile = json.loads(ast.literal_eval(assignment.value.args[0]))
    assert profile["cve"]["applicability_assessment"]["status"] == "affected"
    assert profile["cve"]["affected"] == "unknown"
    assert generated["execution_performed"] is False
    assert generated["network_requests_performed"] == 0


def test_cve_applicability_requires_platform_for_platform_specific_advisories():
    from vre.poc_generation import assess_cve_applicability

    result = assess_cve_applicability(
        candidate={
            "affected_products": [{
                "vendor": "Example",
                "product": "Server",
                "platform": "linux",
                "versions": [{"introduced": "1.0", "fixed": "3.0"}],
            }]
        },
        observed_component={
            "vendor": "Example",
            "product": "Server",
            "version": "2.0",
        },
    )
    assert result["status"] == "unknown"
    assert result["reason"] == "observed_platform_missing"


def test_cve_applicability_supports_open_ended_affected_ranges():
    from vre.poc_generation import assess_cve_applicability

    result = assess_cve_applicability(
        candidate={
            "affected_products": [{
                "vendor": "Example",
                "product": "Server",
                "versions": [{"introduced": "2.0"}],
            }]
        },
        observed_component={
            "vendor": "Example",
            "product": "Server",
            "version": "9.1",
        },
    )
    assert result["status"] == "affected"


def test_cve_applicability_does_not_call_out_of_range_when_another_range_is_unparseable():
    from vre.poc_generation import assess_cve_applicability

    result = assess_cve_applicability(
        candidate={
            "affected_products": [{
                "vendor": "Example",
                "product": "Server",
                "versions": [
                    {"introduced": "1.0", "fixed": "2.0"},
                    {"introduced": "2.0-ubuntu1", "fixed": "3.0"},
                ],
            }]
        },
        observed_component={
            "vendor": "Example",
            "product": "Server",
            "version": "4.0",
        },
    )
    assert result["status"] == "unknown"
    assert result["reason"] == "advisory_contains_uncomparable_version_ranges"
    assert result["uncomparable_ranges"] == 1


def test_cve_applicability_accepts_positive_match_despite_another_unparseable_range():
    from vre.poc_generation import assess_cve_applicability

    result = assess_cve_applicability(
        candidate={
            "affected_products": [{
                "vendor": "Example",
                "product": "Server",
                "versions": [
                    {"introduced": "1.0", "fixed": "3.0"},
                    {"introduced": "2.0-ubuntu1", "fixed": "4.0"},
                ],
            }]
        },
        observed_component={
            "vendor": "Example",
            "product": "Server",
            "version": "2.5",
        },
    )
    assert result["status"] == "affected"


def test_cve_applicability_treats_malformed_product_identity_as_unknown():
    from vre.poc_generation import assess_cve_applicability

    result = assess_cve_applicability(
        candidate={"affected_products": [{"vendor": "Example"}]},
        observed_component={
            "vendor": "Example",
            "product": "Server",
            "version": "1.0",
        },
    )
    assert result["status"] == "unknown"
    assert result["reason"] == "advisory_product_identity_is_incomplete"


def test_cve_applicability_rejects_conflicting_fixed_and_last_affected_bounds():
    from vre.poc_generation import assess_cve_applicability

    result = assess_cve_applicability(
        candidate={
            "affected_products": [{
                "vendor": "Example",
                "product": "Server",
                "versions": [{
                    "introduced": "1.0",
                    "fixed": "3.0",
                    "last_affected": "2.9",
                }],
            }]
        },
        observed_component={
            "vendor": "Example",
            "product": "Server",
            "version": "4.0",
        },
    )
    assert result["status"] == "unknown"
    assert result["uncomparable_ranges"] == 1

