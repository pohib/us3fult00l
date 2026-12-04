"""Deterministic CWE mapping and weakness-indicator hypotheses for Planner findings."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass

from vre.core.models import Finding

_CWE_ID_RE = re.compile(r"^CWE-(\d+)$", re.IGNORECASE)


@dataclass(frozen=True, slots=True)
class CweHypothesis:
    cwe_id: str
    label: str
    knowledge_base_ref: str
    missing_evidence: tuple[str, ...]
    validation_guidance: str
    confidence: str = "low"
    evidence_provenance: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class _Rule:
    cwe_id: str
    label: str
    kb_ref: str
    patterns: tuple[re.Pattern[str], ...]
    missing: tuple[str, ...]
    guidance: str


_RULES = (
    _Rule(
        "CWE-352",
        "Cross-site request forgery",
        "aptt.vuln.csrf",
        (
            re.compile(r"\bcsrf\b", re.I),
            re.compile(r"cross[- ]site request forgery", re.I),
            re.compile(r"anti[- ]csrf", re.I),
        ),
        (
            "cookie authentication behavior",
            "state-changing request and token/Origin validation evidence",
            "cross-site reproduction preconditions and a controlled validation result",
        ),
        "Compare a state-changing request with and without CSRF controls using a "
        "test account and reversible action.",
    ),
    _Rule(
        "CWE-639",
        "Authorization bypass through user-controlled object key",
        "aptt.vuln.idor-bola",
        (
            re.compile(r"\bidor\b", re.I),
            re.compile(r"\bbola\b", re.I),
            re.compile(r"broken object[- ]level authorization", re.I),
            re.compile(r"object[- ]level authorization", re.I),
        ),
        (
            "two principals with distinct object ownership",
            "the same object request under both principals",
            "response/body or state-difference evidence proving cross-principal access",
        ),
        "Compare access to a synthetic object under two distinct test principals; "
        "changing an identifier alone is not confirmation.",
    ),
    _Rule(
        "CWE-862",
        "Missing authorization",
        "aptt.vuln.authorization",
        (
            re.compile(r"\bmissing authorization\b", re.I),
            re.compile(r"\bno authorization (?:check|control|enforcement)\b", re.I),
            re.compile(r"\bauthorization (?:check|control) is missing\b", re.I),
            re.compile(r"\babsence of authorization\b", re.I),
            re.compile(r"\bwithout authorization checks?\b", re.I),
            re.compile(r"\bmissing access[- ]control check\b", re.I),
        ),
        (
            "the operation and resource that should require an authorization decision",
            "the expected policy for the requesting principal and the observed "
            "enforcement path",
            "a controlled request showing the operation succeeds without the "
            "required authorization check",
        ),
        "Compare the same protected operation using an authorized principal and a "
        "principal that should be denied; verify the server-side enforcement path and "
        "resulting data or state, not only the HTTP status.",
    ),
    _Rule(
        "CWE-863",
        "Incorrect authorization",
        "aptt.vuln.authorization",
        (
            re.compile(r"\bincorrect authorization\b", re.I),
            re.compile(r"\bimproper authorization\b", re.I),
            re.compile(r"\bincorrect access[- ]control\b", re.I),
            re.compile(r"\bflawed authorization (?:logic|check)\b", re.I),
            re.compile(r"\bauthorization check is incorrectly implemented\b", re.I),
        ),
        (
            "the intended authorization policy for the principal, action, and resource",
            "the actual policy decision and the code/configuration path producing it",
            "a repeatable policy mismatch using controlled principals and synthetic resources",
        ),
        "Build a principal/action/resource matrix and compare expected policy decisions "
        "with observed server-side results; distinguish a missing check from a check "
        "that evaluates the wrong identity, role, relationship, or condition.",
    ),
    _Rule(
        "CWE-89",
        "SQL injection",
        "aptt.vuln.sqli",
        (
            re.compile(r"\bsql[\s_-]*injection\b", re.I),
            re.compile(r"\bsqli\b", re.I),
        ),
        (
            "affected parameter and request context",
            "repeatable differential evidence that input changes SQL behavior",
            "database/query context or equivalent corroborating evidence",
        ),
        "Use bounded, non-destructive differential checks; database error text alone "
        "is insufficient.",
    ),
    _Rule(
        "CWE-79",
        "Cross-site scripting",
        "aptt.vuln.xss",
        (
            re.compile(r"\bxss\b", re.I),
            re.compile(r"cross[- ]site scripting", re.I),
        ),
        (
            "attacker-controlled source and browser interpretation sink",
            "output context and encoding/sanitization behavior",
            "rendered-browser evidence showing executable interpretation rather than "
            "reflection alone",
        ),
        "Trace controlled input to a browser sink and use inert markers/harmless proof "
        "in a test account.",
    ),
    _Rule(
        "CWE-918",
        "Server-side request forgery",
        "aptt.vuln.ssrf",
        (
            re.compile(r"\bssrf\b", re.I),
            re.compile(r"server[- ]side request forgery", re.I),
        ),
        (
            "input-controlled server-side fetch feature",
            "controlled callback evidence linking the request to the server",
            "scheme, DNS, redirect, and egress-control behavior",
        ),
        "Use only an assessor-controlled callback endpoint; accepting a URL is not "
        "proof of server-side fetching.",
    ),
    _Rule(
        "CWE-22",
        "Path traversal",
        "aptt.vuln.path-traversal",
        (
            re.compile(r"path traversal", re.I),
            re.compile(r"directory traversal", re.I),
        ),
        (
            "affected file/path parameter and server-side file operation",
            "normalization/decoding behavior",
            "controlled test-file access evidence",
        ),
        "Use a harmless known test file in a lab; do not read secrets or "
        "operating-system files.",
    ),
    _Rule(
        "CWE-287",
        "Improper authentication",
        "aptt.vuln.authentication",
        (
            re.compile(r"authentication bypass", re.I),
            re.compile(r"improper authentication", re.I),
            re.compile(r"authentication weakness", re.I),
        ),
        (
            "authentication mechanism and expected identity",
            "request/response evidence across valid and invalid states",
            "repeatable proof that an unauthenticated or incorrect principal gains "
            "authenticated capabilities",
        ),
        "Compare controlled valid/invalid authentication flows; a generic success "
        "status is not proof of bypass.",
    ),
)

_EXPLICIT_CWE_REFS = {
    "CWE-22": "aptt.vuln.path-traversal",
    "CWE-79": "aptt.vuln.xss",
    "CWE-89": "aptt.vuln.sqli",
    "CWE-287": "aptt.vuln.authentication",
    "CWE-352": "aptt.vuln.csrf",
    "CWE-639": "aptt.vuln.idor-bola",
    "CWE-918": "aptt.vuln.ssrf",
    "CWE-284": "aptt.vuln.authorization",
    "CWE-862": "aptt.vuln.authorization",
    "CWE-863": "aptt.vuln.authorization",
}


def normalize_cwe_id(value: str) -> str | None:
    """Normalize a single CWE identifier without accepting arbitrary text."""
    match = _CWE_ID_RE.fullmatch(value.strip())
    return f"CWE-{int(match.group(1))}" if match else None


def references_for_cwe_ids(values: Sequence[str]) -> list[str]:
    """Return curated KB references for explicit CWE identifiers."""
    identifiers = sorted(
        {
            item
            for value in values
            if (item := normalize_cwe_id(value)) is not None
        }
    )
    if not identifiers:
        return []
    references = ["aptt.cwe.selection-mapping"]
    references.extend(
        _EXPLICIT_CWE_REFS[item]
        for item in identifiers
        if item in _EXPLICIT_CWE_REFS
    )
    return list(dict.fromkeys(references))


def infer_cwe_hypotheses(findings: Sequence[Finding]) -> list[CweHypothesis]:
    """Infer unconfirmed CWE candidates while retaining per-finding provenance."""
    candidates: dict[str, dict[str, object]] = {}
    for finding in findings:
        fields = {
            "title": finding.title,
            "description": finding.description or "",
            "template_id": finding.template_id or "",
            "matcher_name": finding.matcher_name or "",
            "tags": " ".join(finding.tags),
        }
        for rule in _RULES:
            matched_fields = tuple(
                name for name, value in fields.items()
                if value and any(pattern.search(value) for pattern in rule.patterns)
            )
            if not matched_fields:
                continue
            entry = candidates.setdefault(rule.cwe_id, {"rule": rule, "provenance": []})
            provenance = entry["provenance"]
            assert isinstance(provenance, list)
            details = [f"source={finding.source}"]
            if finding.finding_id:
                details.append(f"finding_id={finding.finding_id}")
            if finding.host:
                details.append(f"asset={finding.host}")
            if finding.port is not None:
                details.append(f"port={finding.port}")
            if finding.matched_at:
                details.append(f"location={finding.matched_at}")
            details.append(f"matched_field={','.join(matched_fields)}")
            reference = "; ".join(details)
            if reference not in provenance:
                provenance.append(reference)

    hypotheses: list[CweHypothesis] = []
    for cwe_id in sorted(candidates):
        entry = candidates[cwe_id]
        rule = entry["rule"]
        provenance = entry["provenance"]
        assert isinstance(rule, _Rule)
        assert isinstance(provenance, list)
        hypotheses.append(
            CweHypothesis(
                rule.cwe_id, rule.label, rule.kb_ref, rule.missing, rule.guidance,
                confidence="low", evidence_provenance=tuple(provenance),
            )
        )
    return hypotheses


def references_for_hypotheses(
    hypotheses: Sequence[CweHypothesis],
) -> list[str]:
    references = ["aptt.cwe.selection-mapping"] if hypotheses else []
    references.extend(item.knowledge_base_ref for item in hypotheses)
    return list(dict.fromkeys(references))


def validation_guidance_for_cwe_ids(values: Sequence[str]) -> list[str]:
    """Return focused guidance for explicit CWE IDs when a curated rule exists."""
    identifiers = {
        item for value in values
        if (item := normalize_cwe_id(value)) is not None
    }
    guidance_by_id = {rule.cwe_id: rule.guidance for rule in _RULES}
    return list(dict.fromkeys(
        guidance_by_id[item] for item in sorted(identifiers) if item in guidance_by_id
    ))
