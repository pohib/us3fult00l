import pytest

from vre.core.exceptions import ScanParseError
from vre.core.models import ScanInput
from vre.input.parser import parse_scan
from vre.input.source_analysis import analyze_configuration, analyze_python_source


def test_python_ast_detects_command_execution_and_eval() -> None:
    findings = analyze_python_source(
        "import subprocess\nsubprocess.run(user_input, shell=True)\neval(expression)\n", "app.py"
    )
    assert {item.cwe_ids[0] for item in findings} == {"CWE-78", "CWE-95"}
    assert all(item.raw["confidence"] == "low" for item in findings)
    assert all(item.raw["status"] == "proposed" for item in findings)


def test_python_ast_detects_unsafe_deserialization() -> None:
    findings = analyze_python_source(
        "import pickle\nimport yaml\npickle.loads(blob)\nyaml.load(data)\n", "worker.py"
    )
    assert len(findings) == 2
    assert {item.cwe_ids[0] for item in findings} == {"CWE-502"}


def test_python_ast_detects_django_settings_and_redacts_secret() -> None:
    findings = analyze_python_source(
        'SECRET_KEY = "super-secret-value"\nDEBUG = True\nALLOWED_HOSTS = ["*"]\n', "settings.py"
    )
    assert {item.cwe_ids[0] for item in findings} == {"CWE-798", "CWE-489", "CWE-942"}
    assert all("super-secret-value" not in item.model_dump_json() for item in findings)


def test_safe_patterns_do_not_create_shell_or_yaml_false_positive() -> None:
    findings = analyze_python_source(
        'import subprocess\nimport yaml\nsubprocess.run(["tool", value], shell=False)\n'
        "yaml.load(data, Loader=yaml.SafeLoader)\n", "safe.py"
    )
    assert findings == []


def test_configuration_analyzer_detects_values_without_leaking_them() -> None:
    findings = analyze_configuration(
        "API_KEY=top-secret\nDEBUG=true\nALLOWED_HOSTS=*\n", ".env"
    )
    assert {item.cwe_ids[0] for item in findings} == {"CWE-798", "CWE-489", "CWE-942"}
    assert all("top-secret" not in item.model_dump_json() for item in findings)


def test_source_code_format_uses_standard_scan_import_path() -> None:
    result = parse_scan(ScanInput(raw_text="import os\nos.system(user_input)\n",
                                  format="source_code", source_name="module.py"))
    assert result.parser == "source_code"
    assert result.source_name == "module.py"
    assert result.findings[0].cwe_ids == ["CWE-78"]


def test_invalid_python_source_is_rejected() -> None:
    with pytest.raises(ScanParseError):
        analyze_python_source("def broken(:\n", "broken.py")
