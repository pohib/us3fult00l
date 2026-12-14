from __future__ import annotations

from vre.core.poc import PoCRevisionRecord, source_sha256, validate_poc_source


def _revision(source: str) -> PoCRevisionRecord:
    return PoCRevisionRecord(
        revision_id="00000000-0000-0000-0000-000000000001",
        poc_id="00000000-0000-0000-0000-000000000002",
        revision_number=1,
        source_code=source,
        source_sha256=source_sha256(source),
        author="tester",
        created_at="2026-12-10T00:00:00Z",
    )


def test_python_poc_validation_parses_without_executing_source() -> None:
    result = validate_poc_source(
        _revision("raise RuntimeError('must not run')"),
        language="python", title="Diagnostic check", purpose="Check a narrow condition",
    )
    assert result.status == "passed"
    syntax = next(item for item in result.checks if item.check_id == "python_syntax")
    assert syntax.status == "passed"


def test_python_syntax_error_is_reported_as_failed() -> None:
    result = validate_poc_source(
        _revision("def broken(:\n    pass"),
        language="python", title="Broken PoC", purpose="Test syntax handling",
    )
    assert result.status == "failed"
    syntax = next(item for item in result.checks if item.check_id == "python_syntax")
    assert syntax.status == "failed"
    assert "line 1" in syntax.details[0]


def test_risky_source_patterns_are_warnings_not_execution_or_proof() -> None:
    result = validate_poc_source(
        _revision("import subprocess\nsubprocess.run(['id'])"),
        language="python", title="Process probe", purpose="Review process behavior",
    )
    assert result.status == "warning"
    static = next(item for item in result.checks if item.check_id == "static_indicators")
    assert static.status == "warning"
    assert "Process execution" in static.details


def test_unknown_language_syntax_check_is_not_run() -> None:
    result = validate_poc_source(
        _revision("print('hello')"),
        language="custom-runtime", title="Custom PoC", purpose="Syntax support is not registered",
    )
    assert result.status == "warning"
    assert next(item for item in result.checks if item.check_id == "syntax").status == "not_run"
