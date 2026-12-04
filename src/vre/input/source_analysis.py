"""Deterministic, non-executing source and configuration analysis."""

import ast
import re

from vre.core.exceptions import ScanParseError
from vre.core.models import Finding, ParseResult

_RULES = {
    "CWE-16": ("Security misconfiguration", "Review the effective deployment configuration."),
    "CWE-78": (
        "Potential OS command injection",
        "Trace untrusted input and verify command construction.",
    ),
    "CWE-89": (
        "Potential SQL injection",
        "Verify query construction and use parameterized database APIs.",
    ),
    "CWE-95": (
        "Dynamic evaluation of input",
        "Establish whether an attacker can influence eval/exec input.",
    ),
    "CWE-352": (
        "CSRF protection disabled for a Django view",
        "Verify the endpoint's state-changing behavior and compensating protections.",
    ),
    "CWE-502": (
        "Unsafe deserialization",
        "Determine whether attacker-controlled bytes reach object deserialization.",
    ),
    "CWE-601": (
        "Potential open redirect",
        "Verify whether the redirect destination is attacker-controlled.",
    ),
    "CWE-611": (
        "Potential unsafe XML parsing",
        "Check parser hardening and external entity resolution.",
    ),
    "CWE-614": (
        "Sensitive cookie missing Secure attribute",
        "Verify HTTPS deployment and effective cookie settings.",
    ),
    "CWE-798": (
        "Hard-coded credential or secret",
        "Verify whether the literal is live; never disclose its value.",
    ),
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
        raw={
            "analysis_kind": "python_ast",
            "location": {"file": filename, "line": line, "column": column},
            "confidence": "low",
            "status": "proposed",
            "validation_guidance": guidance,
            "framework_hints": (
                ["django"]
                if "django" in filename.lower() or cwe in {"CWE-352", "CWE-614"}
                else []
            ),
        },
    )


def _name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    if isinstance(node, ast.Subscript):
        return _name(node.value)
    return ""


def _is_request_source(node: ast.AST) -> bool:
    name = _name(node)
    return any(token in name for token in (
        "request.GET", "request.POST", "request.data", "request.query_params",
        "request.COOKIES", "request.headers", "request.META",
    )) or (isinstance(node, ast.Call) and _name(node.func).startswith((
        "request.GET.", "request.POST.", "request.data.", "request.query_params.",
        "request.COOKIES.", "request.headers.",
    )))


class _FlowAnalyzer:
    """Small intraprocedural taint pass; deliberately does not claim full data-flow proof."""

    def __init__(self, filename: str) -> None:
        self.filename = filename
        self.findings: list[Finding] = []
        self.tainted: set[str] = set()

    def add(self, cwe: str, node: ast.AST, detail: str) -> None:
        self.findings.append(_finding(
            cwe, self.filename, getattr(node, "lineno", 1),
            getattr(node, "col_offset", 0), detail,
        ))

    def tainted_expr(self, node: ast.AST) -> bool:
        if _is_request_source(node):
            return True
        if isinstance(node, ast.Name):
            return node.id in self.tainted
        if isinstance(node, ast.Constant):
            return False
        if isinstance(node, ast.Call):
            name = _name(node.func)
            if name in {"int", "float", "bool"} and node.args:
                return self.tainted_expr(node.args[0])
            return any(self.tainted_expr(arg) for arg in node.args) or any(
                self.tainted_expr(item.value) for item in node.keywords
            )
        return any(self.tainted_expr(child) for child in ast.iter_child_nodes(node))

    def visit_block(self, statements: list[ast.stmt]) -> None:
        for statement in statements:
            self.visit_statement(statement)

    def visit_statement(self, node: ast.stmt) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            previous = self.tainted.copy()
            self.tainted.clear()
            self.visit_block(node.body)
            self.tainted = previous
            return
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
            value = node.value
            is_tainted = self.tainted_expr(value)
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                if isinstance(target, ast.Name):
                    if is_tainted:
                        self.tainted.add(target.id)
                    else:
                        self.tainted.discard(target.id)
            self.visit_expr(value)
            return
        if isinstance(node, ast.Expr):
            self.visit_expr(node.value)
            return
        if isinstance(node, ast.If):
            self.visit_expr(node.test)
            before = self.tainted.copy()
            self.visit_block(node.body)
            body = self.tainted.copy()
            self.tainted = before.copy()
            self.visit_block(node.orelse)
            self.tainted |= body
            return
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.stmt):
                self.visit_statement(child)
            elif isinstance(child, ast.expr):
                self.visit_expr(child)

    def visit_expr(self, node: ast.AST) -> None:
        if isinstance(node, ast.Call):
            name = _name(node.func)
            first_tainted = bool(node.args) and self.tainted_expr(node.args[0])
            if name in {"eval", "exec"} and first_tainted:
                self.add("CWE-95", node, f"Untrusted request-derived data reaches {name}().")
            shell = name in {"os.system", "os.popen"} or name.startswith("subprocess.")
            shell_true = any(
                item.arg == "shell" and isinstance(item.value, ast.Constant)
                and item.value.value is True for item in node.keywords
            )
            if shell and first_tainted and (not name.startswith("subprocess.") or shell_true):
                self.add(
                    "CWE-78", node,
                    f"Request-derived data reaches shell execution via {name}().",
                )
            if name.endswith((".execute", ".executemany")) and node.args:
                query = node.args[0]
                parameterized = len(node.args) > 1 or any(
                    item.arg in {"params", "parameters"} for item in node.keywords
                )
                if self.tainted_expr(query) and not parameterized:
                    self.add(
                        "CWE-89", node,
                        "Request-derived data reaches SQL execution without separate parameters.",
                    )
            if name in {"redirect", "HttpResponseRedirect", "django.shortcuts.redirect"} \
                    and first_tainted:
                self.add("CWE-601", node, "Request-derived data reaches a redirect destination.")
            for child in node.args:
                self.visit_expr(child)
            for item in node.keywords:
                self.visit_expr(item.value)
        else:
            for child in ast.iter_child_nodes(node):
                if isinstance(child, ast.expr):
                    self.visit_expr(child)


def _dedupe(items: list[Finding]) -> list[Finding]:
    unique: dict[str, Finding] = {}
    for item in items:
        unique[item.finding_id or str(len(unique))] = item
    return list(unique.values())


def analyze_python_source(text: str, filename: str = "source.py") -> list[Finding]:
    """Parse Python AST and perform conservative intraprocedural source-to-sink checks."""
    try:
        tree = ast.parse(text, filename=filename)
    except (SyntaxError, ValueError) as exc:
        raise ScanParseError(f"Unable to parse Python source {filename}: {exc}") from exc

    flow = _FlowAnalyzer(filename)
    flow.visit_block(tree.body)
    findings = flow.findings

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if any(_name(decorator).endswith("csrf_exempt") for decorator in node.decorator_list):
                findings.append(_finding("CWE-352", filename, node.lineno, node.col_offset,
                                         "Django view is decorated with csrf_exempt."))
        if isinstance(node, ast.Call):
            name = _name(node.func)
            if name in {"pickle.load", "pickle.loads", "dill.load", "dill.loads"}:
                findings.append(_finding("CWE-502", filename, node.lineno, node.col_offset,
                                         f"Object deserialization via {name}() detected."))
            if name == "yaml.load":
                safe = any(
                    item.arg == "Loader" and _name(item.value).endswith("SafeLoader")
                    for item in node.keywords
                )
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
                                             f"{target.id} is assigned a string literal (redacted).",
                    ))
                if key == "DEBUG" and isinstance(value, ast.Constant) and value.value is True:
                    findings.append(_finding("CWE-16", filename, node.lineno, node.col_offset,
                                             "DEBUG is explicitly enabled."))
                if key in {"SESSION_COOKIE_SECURE", "CSRF_COOKIE_SECURE"} \
                        and isinstance(value, ast.Constant) and value.value is False:
                    findings.append(_finding("CWE-614", filename, node.lineno, node.col_offset,
                                             f"{key}=False disables the cookie Secure attribute."))
                if key == "ALLOWED_HOSTS" and isinstance(value, (ast.List, ast.Tuple)) \
                        and any(
                            isinstance(item, ast.Constant) and item.value == "*"
                            for item in value.elts
                        ):
                    findings.append(_finding("CWE-16", filename, node.lineno, node.col_offset,
                                             "ALLOWED_HOSTS contains a wildcard."))

    return _dedupe(findings)


def analyze_configuration(text: str, filename: str = "config.env") -> list[Finding]:
    """Inspect common dotenv/INI/YAML-like key-value configuration without loading it."""
    findings: list[Finding] = []
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.lstrip().startswith(("#", ";")):
            continue
        match = re.match(
            r"(?i)\s*(SECRET_KEY|API_KEY|ACCESS_TOKEN|PASSWORD|PRIVATE_KEY)\s*[:=]\s*(.+)", line
        )
        if match:
            value = match.group(2).strip().strip("\"'")
            placeholders = {"$" + "{secret}", "$" + "{vault}", "changeme", "replace_me"}
            if value and value.lower() not in placeholders:
                findings.append(_finding("CWE-798", filename, number, 0,
                                         f"{match.group(1)} has a literal value (redacted)."))
        if re.match(r"(?i)^\s*DEBUG\s*[:=]\s*(true|1|yes)\s*(?:#.*)?$", line):
            findings.append(_finding("CWE-16", filename, number, 0, "Debug mode is enabled."))
        insecure_cookie = re.match(
            r"(?i)^\s*(SESSION_COOKIE_SECURE|CSRF_COOKIE_SECURE)\s*[:=]\s*(false|0|no)\s*(?:#.*)?$",
            line,
        )
        if insecure_cookie:
            findings.append(_finding("CWE-614", filename, number, 0,
                                     "Cookie Secure attribute is disabled."))
        if re.match(r"(?i)^\s*ALLOWED_HOSTS\s*[:=].*\*", line):
            findings.append(_finding("CWE-16", filename, number, 0,
                                     "Allowed-host configuration contains a wildcard."))
    return _dedupe(findings)


def parse_source_code(text: str, filename: str = "source.py") -> ParseResult:
    findings = (analyze_configuration(text, filename)
                if filename.lower().endswith((".env", ".ini", ".cfg", ".yaml", ".yml", ".toml"))
                else analyze_python_source(text, filename))
    return ParseResult(
        parser="source_code", services=[], findings=findings,
        warnings=(
            [] if findings else ["No supported source/configuration indicators were detected."]
        ),
    )
