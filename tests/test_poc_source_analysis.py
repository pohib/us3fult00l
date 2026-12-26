from __future__ import annotations

from vre.poc_source_analysis import analyze_source_behavior


def test_source_behavior_summary_is_a_string_for_findings_and_clean_source() -> None:
    detected = analyze_source_behavior("import subprocess\nsubprocess.run(['id'])", "python")
    clean = analyze_source_behavior("value = 1\nprint(value)", "python")

    assert isinstance(detected["summary"], str)
    assert "Found 1 behavior indicators" in detected["summary"]
    assert isinstance(clean["summary"], str)
    assert "No configured behavior indicators" in clean["summary"]


def test_source_behavior_reports_stable_line_numbers_and_categories() -> None:
    result = analyze_source_behavior(
        "value = 1\nimport subprocess\nsubprocess.run(['id'])\n",
        "python",
    )

    assert result["status"] == "warning"
    assert result["source_executed"] is False
    assert result["findings"] == [
        {
            "category": "process_execution",
            "line": 3,
            "indicator": "subprocess.run(",
            "summary": "Operating-system process execution",
        }
    ]


def test_source_behavior_unknown_language_is_explicitly_not_run() -> None:
    result = analyze_source_behavior("print('hello')", "unknown-runtime")

    assert result["status"] == "not_run"
    assert result["findings"] == []
    assert isinstance(result["summary"], str)
    assert result["source_executed"] is False
