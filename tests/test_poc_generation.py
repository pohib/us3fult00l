from __future__ import annotations

import ast

import pytest

from vre.poc_generation import build_diagnostic_poc_source


def test_http_status_generator_is_deterministic_and_does_not_contact_target() -> None:
    first = build_diagnostic_poc_source(template="http_status", expected_status=204)
    second = build_diagnostic_poc_source(template="http_status", expected_status=204)
    assert first["source_code"] == second["source_code"]
    ast.parse(first["source_code"])
    assert first["generator_version"] == "1.0.0"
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
    assert '"name": "X-Environment"' in header["source_code"]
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
