"""Non-executing source and configuration analysis."""

import ast
import re
from vre.core.exceptions import ScanParseError
from vre.core.models import Finding, ParseResult

_RULES = {
    "CWE-78": ("Potential OS command injection sink", "Trace untrusted input into the command."),
    "CWE-95": ("Dynamic evaluation of input", "Establish whether an attacker can influence eval/exec input."),
    "CWE-502": ("Unsafe deserialization", "Determine whether attacker-controlled bytes reach object deserialization."),
    "CWE-611": ("Potential unsafe XML parsing", "Check parser hardening and external entity resolution."),
    "CWE-798": ("Hard-coded credential or secret", "Verify whether the literal is live; never disclose its value."),
    "CWE-489": ("Debug code enabled in deployment configuration", "Establish whether the setting is active in deployment."),
    "CWE-16": ("Security misconfiguration", "Review the effective deployment configuration and intended trust boundary."),
}


def _finding(cwe: str, filename: str, line: int, column: int, detail: str) -> Finding:
    title, guidance = _RULES[cwe]
    return Finding(
        source="aptt_source_analysis",
        finding_id=f"{filename}:{line}:{column}:{cwe}",
        title=title,
        description=f"{detail} {guidance}",
        severity="info",
        matched_at=filename,
        cwe_ids=[cwe],
        tags=["source-analysis", "static-analysis", "candidate"],
        raw={"analysis_kind": "python_ast", "location": {
            "file": filename, "line": line, "column": column,
        }, "confidence": "low", "status": "proposed", "validation_guidance": guidance},
    )


def _name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def _dedupe(items: list[Finding]) -> list[Finding]:
    result: dict[str, Finding] = {}
    for item in items:
        result[item.finding_id or str(len(result))] = item
    return list(result.values())


def analyze_python_source(text: str, filename: str = "source.py") -> list[Finding]:
    """Parse Python AST without importing or executing the assessed source."""
    try:
        tree = ast.parse(text, filename=filename)
    except (SyntaxError, ValueError) as exc:
        raise ScanParseError(f"Unable to parse Python source {filename}: {exc}") from exc
    findings: list[Finding] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = _name(node.func)
            if name in {"eval", "exec"}:
                findings.append(_finding("CWE-95", filename, node.lineno, node.col_offset,
                                          f"Call to {name}() detected."))
            shell_call = name in {"os.system", "os.popen"}
            subprocess_call = name in {"subprocess.Popen", "subprocess.run", "subprocess.call",
                                        "subprocess.check_call", "subprocess.check_output"}
            shell_true = any(
                item.arg == "shell" and isinstance(item.value, ast.Constant)
                and item.value.value is True for item in node.keywords
            )
            if shell_call or (subprocess_call and shell_true):
                findings.append(_finding("CWE-78", filename, node.lineno, node.col_offset,
                                          f"Shell command execution via {name}() detected."))
            if name in {"pickle.load", "pickle.loads", "dill.load", "dill.loads"}:
                findings.append(_finding("CWE-502", filename, node.lineno, node.col_offset,
                                          f"Object deserialization via {name}() detected."))
            if name == "yaml.load":
                safe = any(item.arg == "Loader" and _name(item.value).endswith("SafeLoader")
                           for item in node.keywords)
                if not safe:
                    findings.append(_finding("CWE-502", filename, node.lineno, node.col_offset,
                                              "yaml.load() has no explicit SafeLoader."))
            if name in {"xml.etree.ElementTree.parse", "xml.etree.ElementTree.fromstring",
                        "lxml.etree.parse", "lxml.etree.fromstring"}:
                findings.append(_finding("CWE-611", filename, node.lineno, node.col_offset,
                                          f"XML parser call {name}() requires hardening review."))
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            value = node.value
            for target in targets:
                if not isinstance(target, ast.Name):
                    continue
                key = target.id.upper()
                if key in {"SECRET_KEY", "API_KEY", "ACCESS_TOKEN", "PASSWORD", "PRIVATE_KEY"} \
                        and isinstance(value, ast.Constant) and isinstance(value.value, str) \
                        and value.value.strip():
                    findings.append(_finding("CWE-798", filename, node.lineno, node.col_offset,
                                              f"{target.id} is assigned a string literal (redacted)."))
                if key == "DEBUG" and isinstance(value, ast.Constant) and value.value is True:
                    findings.append(_finding("CWE-489", filename, node.lineno, node.col_offset,
                                              "DEBUG is explicitly enabled."))
                if key == "ALLOWED_HOSTS" and isinstance(value, (ast.List, ast.Tuple)) \
                        and any(isinstance(x, ast.Constant) and x.value == "*" for x in value.elts):
                    findings.append(_finding("CWE-16", filename, node.lineno, node.col_offset,
                                              "ALLOWED_HOSTS contains a wildcard."))
    return _dedupe(findings)


def analyze_configuration(text: str, filename: str = "config.env") -> list[Finding]:
    """Inspect common dotenv/INI/YAML-like key-value configuration without loading it."""
    findings: list[Finding] = []
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.lstrip().startswith(("#", ";")):
            continue
        match = re.match(r"(?i)\s*(SECRET_KEY|API_KEY|ACCESS_TOKEN|PASSWORD|PRIVATE_KEY)\s*[:=]\s*(.+)", line)
        if match:
            value = match.group(2).strip().strip("\"'")
            if value and value.lower() not in {"\${secret}", "\${vault}", "changeme", "replace_me"}:
                findings.append(_finding("CWE-798", filename, number, 0,
                                          f"{match.group(1)} has a literal value (redacted)."))
        if re.match(r"(?i)^\s*DEBUG\s*[:=]\s*(true|1|yes)\s*(?:#.*)?$", line):
            findings.append(_finding("CWE-489", filename, number, 0, "Debug mode is enabled."))
        if re.match(r"(?i)^\s*ALLOWED_HOSTS\s*[:=].*\*", line):
            findings.append(_finding("CWE-16", filename, number, 0,
                                      "Allowed-host configuration contains a wildcard."))
    return _dedupe(findings)


def parse_source_code(text: str, filename: str = "source.py") -> ParseResult:
    findings = (analyze_configuration(text, filename)
                if filename.lower().endswith((".env", ".ini", ".cfg", ".yaml", ".yml", ".toml"))
                else analyze_python_source(text, filename))
    return ParseResult(parser="source_code", services=[], findings=findings,
                       warnings=[] if findings else [
                           "No supported source/configuration indicators were detected."
                       ])
