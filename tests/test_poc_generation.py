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
    assert "65536" in first["usage_guide"]["limitations"][1]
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
    with pytest.raises(ValueError, match="1 to 30"):
        build_diagnostic_poc_source(template="http_status", timeout_seconds=31)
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
    assert "65536" in source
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
