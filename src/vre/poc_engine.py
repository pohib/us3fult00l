"""Persistent PoC Engine operations backed by PostgreSQL."""
from __future__ import annotations

import hashlib
import json
import math
import re
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from vre.core.models import ComponentFingerprint
from vre.core.poc import (
    PoCExecutionAttemptRecord,
    PoCOrigin,
    PoCRecord,
    PoCRevisionRecord,
    PoCType,
    PoCValidationRecord,
    source_sha256,
    validate_poc_source,
)
from vre.core.scope import ScopeAction
from vre.core.tasks import TaskAction
from vre.storage import (
    _component_asset_identity,
    _connect,
    _json_load,
    append_evidence_record,
    create_task,
    get_engagement,
    get_engagement_cwe_hypotheses,
    get_engagement_findings,
    get_report,
    get_task,
    list_asset_relationships,
    list_assets,
    transition_task_record,
)


def _redact_poc_output(value: str) -> str:
    """Remove common credential material before process output enters Evidence."""
    redactions = (
        (
            re.compile(r"(?i)(authorization\s*:\s*bearer\s+)[A-Za-z0-9._~+/-]+=*"),
            r"\1[REDACTED]",
        ),
        (
            re.compile(
                r"""(?i)(\b(?:password|passwd|token|secret|api[_-]?key|access[_-]?key)"""
                r"""\b["']?\s*[=:]\s*["']?)([^\s,;"']+)"""
            ),
            r"\1[REDACTED]",
        ),
        (
            re.compile(r"(?i)(set-cookie:\s*[^=;\s]+\s*=)[^;\r\n]+"),
            r"\1[REDACTED]",
        ),
        (
            re.compile(
                r"(?s)(-----BEGIN [A-Z ]*PRIVATE KEY-----).*?"
                r"(-----END [A-Z ]*PRIVATE KEY-----|$)"
            ),
            r"\1[REDACTED]\2",
        ),
    )
    redacted = value
    for pattern, replacement in redactions:
        redacted = pattern.sub(replacement, redacted)
    return redacted


class PocOutputStreamRedactor:
    """Redact complete output lines while retaining only a bounded partial line."""

    _MAX_LINE_CHARS = 64 * 1024
    _PRIVATE_KEY_BEGIN = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
    _PRIVATE_KEY_END = re.compile(r"-----END [A-Z ]*PRIVATE KEY-----")

    def __init__(self) -> None:
        self._pending = ""
        self._discard_all = False
        self._inside_private_key = False

    def _redact_line(self, line: str) -> str:
        newline = "\n" if line.endswith("\n") else ""
        content = line[:-1] if newline else line
        if self._inside_private_key:
            ending = self._PRIVATE_KEY_END.search(content)
            if ending is None:
                return ""
            self._inside_private_key = False
            return ending.group(0) + newline
        beginning = self._PRIVATE_KEY_BEGIN.search(content)
        if beginning is not None:
            ending = self._PRIVATE_KEY_END.search(content, beginning.end())
            prefix = (
                _redact_poc_output(content[:beginning.start()])
                if beginning.start() <= self._MAX_LINE_CHARS
                else "[long output prefix omitted]"
            )
            if ending is not None:
                return (
                    prefix + beginning.group(0) + "[REDACTED]"
                    + ending.group(0) + newline
                )
            self._inside_private_key = True
            return prefix + beginning.group(0) + " [REDACTED]" + newline
        return _redact_poc_output(line)

    def feed(self, chunk: str) -> str:
        if not isinstance(chunk, str):
            raise ValueError("PoC output chunks must be text.")
        if self._discard_all:
            return ""
        self._pending += chunk
        output: list[str] = []
        while "\n" in self._pending:
            line, self._pending = self._pending.split("\n", 1)
            if len(line) > self._MAX_LINE_CHARS:
                if self._PRIVATE_KEY_BEGIN.search(line):
                    output.append(self._redact_line(line + "\n"))
                else:
                    output.append("[long output line omitted; remaining live output suppressed]\n")
                self._discard_all = True
            else:
                output.append(self._redact_line(line + "\n"))
        if len(self._pending) > self._MAX_LINE_CHARS:
            if self._PRIVATE_KEY_BEGIN.search(self._pending):
                output.append(self._redact_line(self._pending))
            else:
                output.append("[long output line omitted; remaining live output suppressed]\n")
                self._discard_all = True
            self._pending = ""
        return "".join(output)

    def finish(self) -> str:
        pending, self._pending = self._pending, ""
        if self._discard_all or self._inside_private_key or not pending:
            return ""
        if len(pending) > self._MAX_LINE_CHARS:
            return "[long output line omitted; remaining live output suppressed]\n"
        return self._redact_line(pending)


def _poc_execution_process_payload(
    process_result: dict[str, object] | None,
) -> dict[str, object]:
    """Persist redacted process streams while retaining raw-output integrity digests."""
    if process_result is None:
        return {}
    stdout = str(process_result.get("stdout") or "")
    stderr = str(process_result.get("stderr") or "")
    arguments = process_result.get("arguments") or []
    argument_digest = hashlib.sha256(
        json.dumps(arguments, ensure_ascii=False, default=str).encode("utf-8")
    ).hexdigest()
    redacted_stdout = _redact_poc_output(stdout)
    redacted_stderr = _redact_poc_output(stderr)
    stdout_excerpt = redacted_stdout[:6000]
    stderr_excerpt = redacted_stderr[:6000]
    return {
        "process": {
            "performed": bool(process_result.get("performed")),
            "runtime_argv": [
                _redact_poc_output(str(item))
                for item in (process_result.get("runtime_argv") or [])
            ],
            "arguments_sha256": argument_digest,
            "exit_code": process_result.get("exit_code"),
            "error": (
                _redact_poc_output(str(process_result.get("error")))
                if process_result.get("error") else None
            ),
            "stdout": redacted_stdout,
            "stderr": redacted_stderr,
            "stdout_excerpt": stdout_excerpt,
            "stderr_excerpt": stderr_excerpt,
            "stdout_sha256": str(
                process_result.get("stdout_sha256")
                or hashlib.sha256(stdout.encode("utf-8")).hexdigest()
            ),
            "stderr_sha256": str(
                process_result.get("stderr_sha256")
                or hashlib.sha256(stderr.encode("utf-8")).hexdigest()
            ),
            "stdout_redacted": redacted_stdout != stdout,
            "stderr_redacted": redacted_stderr != stderr,
            "stdout_bytes": int(
                process_result.get("stdout_bytes", len(stdout.encode("utf-8")))
            ),
            "stderr_bytes": int(
                process_result.get("stderr_bytes", len(stderr.encode("utf-8")))
            ),
            "stdout_truncated": (
                bool(process_result.get("stdout_truncated"))
                or len(redacted_stdout) > 6000
            ),
            "stderr_truncated": (
                bool(process_result.get("stderr_truncated"))
                or len(redacted_stderr) > 6000
            ),
            "output_limit_bytes_per_stream": process_result.get(
                "output_limit_bytes_per_stream"
            ),
            "output_callback_errors": [
                _redact_poc_output(str(item))[:500]
                for item in (process_result.get("output_callback_errors") or [])[:20]
            ],
        }
    }


def _normalize_identifiers(
    values: list[str] | None,
    *,
    pattern: str,
    label: str,
    strict: bool,
) -> list[str]:
    normalized = sorted({
        str(value).strip().upper()
        for value in (values or [])
        if str(value).strip()
    })
    invalid = [value for value in normalized if re.fullmatch(pattern, value) is None]
    if invalid and strict:
        raise ValueError(f"Invalid {label} identifier(s): {', '.join(invalid)}")
    return [value for value in normalized if value not in invalid]


def build_poc_generation_guidance(
    *,
    finding: dict[str, object] | None,
    cve_ids: list[str],
    cve_candidates: list[dict[str, object]],
    cwe_ids: list[str],
    active_hypotheses: list[dict[str, object]],
    evidence_refs: list[str],
    unresolved_cves: list[str],
    unresolved_cwes: list[str],
) -> dict[str, object]:
    """Describe generation context and evidence gaps without inventing target facts."""
    access_control = {
        "CWE-284", "CWE-285", "CWE-639", "CWE-862", "CWE-863", "CWE-269",
    }
    cwe_requirements: dict[str, list[str]] = {
        "CWE-79": [
            "Identify the controllable input source, output sink and encoding context.",
        ],
        "CWE-89": [
            "Identify the input parameter, query sink and database engine/version.",
        ],
    }
    required_evidence = [
        "Confirm the affected component and exact product/version/build.",
        "Confirm the target platform, architecture and runtime.",
        "Attach a reproducible request/response, scanner artifact or source-level evidence.",
        "Record preconditions and a repeatable reproduction sequence.",
        "Define expected secure behavior and the observed behavior to compare.",
    ]
    if finding is None:
        required_evidence.insert(
            0, "Select an Engagement Finding or provide concrete, attributable test evidence."
        )
    for cwe_id in cwe_ids:
        if cwe_id in access_control:
            required_evidence.extend([
                "For authorization weaknesses, identify test principals and their roles.",
                "Describe object ownership, object identifiers and the expected access policy.",
                "Record the relevant trust boundary and the action being authorized.",
            ])
        required_evidence.extend(cwe_requirements.get(cwe_id, []))

    tracks = []
    if cve_ids:
        tracks.append({
            "track": "cve",
            "identifiers": cve_ids,
            "resolved_candidates": [item.get("cve_id") for item in cve_candidates],
            "unresolved_identifiers": unresolved_cves,
        })
    if cwe_ids:
        tracks.append({
            "track": "cwe",
            "identifiers": cwe_ids,
            "active_hypothesis_count": len(active_hypotheses),
            "unresolved_identifiers": unresolved_cwes,
        })
    if not tracks:
        tracks.append({
            "track": "finding_only",
            "identifiers": [],
            "resolved_candidates": [],
            "unresolved_identifiers": [],
        })
    has_research_context = bool(cve_candidates or active_hypotheses)
    return {
        "schema_version": 1,
        "status": (
            "context_available_review_required"
            if has_research_context else "insufficient_context"
        ),
        "finding_bound": finding is not None,
        "evidence_reference_count": len(evidence_refs),
        "tracks": tracks,
        "required_evidence_review": list(dict.fromkeys(required_evidence)),
        "unresolved_context": {
            "cve_ids": unresolved_cves,
            "cwe_ids": unresolved_cwes,
        },
        "generation_capabilities": {
            "generic_diagnostic_templates": True,
            "vulnerability_specific_diagnostic": has_research_context and finding is not None,
            "exploit_generation": True,
            "exploit_scaffold_only": True,
        },
        "non_inferred_facts": [
            "A CWE identifier never implies a CVE identifier, or vice versa.",
            "Product versions, platform, prerequisites and exploitability are never guessed.",
            "A public reference or static check is not proof of vulnerability or exploitability.",
        ],
        "evidence_refs": evidence_refs,
    }


def resolve_poc_context(
    *,
    engagement_id: str | None = None,
    finding_id: str | None = None,
    cve_ids: list[str] | None = None,
    cwe_ids: list[str] | None = None,
) -> dict[str, object]:
    """Resolve independent CVE and CWE context for one PoC without deriving either.

    CVE detail is taken only from the Finding's declared CVE IDs and its linked
    report. CWE detail is taken only from scanner-declared CWE IDs and persisted
    finding-scoped CWE hypotheses. Explicit operator IDs are retained separately.
    """
    if finding_id and not engagement_id:
        raise ValueError("A finding-linked PoC context requires an Engagement.")
    explicit_cves = _normalize_identifiers(
        cve_ids, pattern=r"CVE-\d{4}-\d{4,}", label="CVE", strict=True
    )
    explicit_cwes = _normalize_identifiers(
        cwe_ids, pattern=r"CWE-\d+", label="CWE", strict=True
    )
    finding_record = None
    report = None
    hypotheses = []
    finding_context: dict[str, object] | None = None
    scanner_cves: list[str] = []
    scanner_cwes: list[str] = []
    if engagement_id:
        engagement = get_engagement(engagement_id)
        if engagement is None:
            raise ValueError("Engagement not found.")
        if finding_id:
            finding_record = next(
                (
                    item for item in get_engagement_findings(engagement_id)
                    if item.finding_id == finding_id
                ),
                None,
            )
            if finding_record is None:
                raise ValueError("Finding does not belong to the selected Engagement.")
            finding = finding_record.finding
            scanner_cves = _normalize_identifiers(
                finding.cve_ids,
                pattern=r"CVE-\d{4}-\d{4,}",
                label="CVE",
                strict=False,
            )
            scanner_cwes = _normalize_identifiers(
                finding.cwe_ids,
                pattern=r"CWE-\d+",
                label="CWE",
                strict=False,
            )
            last_report_id = finding_record.last_report_id
            report = (
                get_report(int(last_report_id))
                if last_report_id is not None
                else None
            )
            # A Finding's report link is engagement-scoped. Never expose CVE
            # metadata from a report whose ownership contradicts that link.
            report_linkage_mismatch = False
            if report is not None:
                report_engagement_id = getattr(report, "engagement_id", None)
                report_linkage_mismatch = (
                    report_engagement_id is not None
                    and str(report_engagement_id) != engagement_id
                )
                origin_task_id = getattr(report, "origin_task_id", None)
                if origin_task_id and not report_linkage_mismatch:
                    origin_task = get_task(str(origin_task_id))
                    report_linkage_mismatch = (
                        origin_task is None
                        or str(getattr(origin_task, "engagement_id", "")) != engagement_id
                    )
                if report_linkage_mismatch:
                    report = None
            hypotheses = get_engagement_cwe_hypotheses(engagement_id, finding_id)
            finding_context = {
                "finding_id": finding_record.finding_id,
                "title": finding.title,
                "source": finding.source,
                "host": finding.host,
                "port": finding.port,
                "matched_at": finding.matched_at,
                "severity": finding.severity,
                "cvss_score": finding.cvss_score,
                "references": list(finding.references),
                "last_report_id": (
                    None if report_linkage_mismatch else finding_record.last_report_id
                ),
                "occurrence_count": finding_record.occurrence_count,
            }

    cve_values = sorted(set(explicit_cves) | set(scanner_cves))
    active_hypotheses = [
        item for item in hypotheses
        if item.status not in {"rejected", "superseded"}
    ]
    hypothesis_cwes = [item.cwe_id for item in active_hypotheses]
    cwe_values = sorted(set(explicit_cwes) | set(scanner_cwes) | set(hypothesis_cwes))

    report_candidates = {
        item.cve_id: item
        for item in (getattr(report, "vulnerabilities", []) if report is not None else [])
        if item.cve_id in cve_values
    }
    from vre.correlation.cpe import collect_cpe_match_results

    report_components = getattr(report, "components", []) if report is not None else []
    cve_candidates = []
    for candidate_id in sorted(report_candidates):
        candidate = report_candidates[candidate_id].model_dump(mode="json")
        configurations = candidate.get("nvd_configurations", [])
        component_assessments = []
        if isinstance(configurations, list) and configurations:
            for component in report_components:
                component_cpes = getattr(component, "cpe", [])
                if not isinstance(component_cpes, list) or not component_cpes:
                    continue
                vulnerable_matches = []
                indeterminate_matches = []
                for target_cpe in component_cpes:
                    if not isinstance(target_cpe, str):
                        continue
                    for criteria, vulnerable, result in collect_cpe_match_results(
                        configurations, target_cpe
                    ):
                        if not vulnerable:
                            continue
                        match = {"criteria": criteria, "target_cpe": target_cpe}
                        if result is True:
                            vulnerable_matches.append(match)
                        elif result is None:
                            indeterminate_matches.append(match)
                component_assessments.append({
                    "component": {
                        "name": getattr(component, "name", ""),
                        "version": getattr(component, "version", None),
                        "purl": getattr(component, "purl", None),
                        "bom_ref": getattr(component, "bom_ref", None),
                        "source_format": getattr(component, "source_format", None),
                    },
                    "status": "candidate_match" if vulnerable_matches else "unknown",
                    "assessment_scope": "component_vulnerable_cpe_criterion_only",
                    "host_applicability": "unknown",
                    "host_applicability_reason": (
                        "component_to_host_relationship_not_available"
                    ),
                    "reason": (
                        "nvd_vulnerable_cpe_criterion_matched"
                        if vulnerable_matches
                        else "no_positive_vulnerable_cpe_match"
                    ),
                    "matched_vulnerable_criteria": vulnerable_matches,
                    "indeterminate_vulnerable_criteria": indeterminate_matches,
                })
        candidate["component_applicability"] = component_assessments
        cve_candidates.append(candidate)
    if (
        report is not None
        and engagement_id
        and any(
            isinstance(candidate.get("nvd_configurations"), list)
            and candidate["nvd_configurations"]
            for candidate in cve_candidates
        )
    ):
        engagement_assets = list_assets(engagement_id)
        runtime_assets = {
            str(entry["asset"].asset_id): {
                "asset_type": entry["asset"].asset_type,
                "canonical_value": entry["asset"].canonical_value,
                "display_name": entry["asset"].display_name,
            }
            for entry in engagement_assets
        }
        runtime_relationships = [
            item.model_dump(mode="json")
            for item in list_asset_relationships(engagement_id)
        ]
        component_payloads = [
            item.model_dump(mode="json") for item in report_components
        ]
        for candidate in cve_candidates:
            configurations = candidate.get("nvd_configurations", [])
            candidate["runtime_container_applicability"] = (
                _runtime_container_cve_applicability(
                    configurations, component_payloads,
                    runtime_assets, runtime_relationships,
                    report_id=report.report_id,
                    sbom_source_sha256=report.source_sha256,
                )
                if isinstance(configurations, list) and configurations else []
            )
    unresolved_cves = sorted(set(cve_values) - set(report_candidates))
    known_hypothesis_ids = {item.cwe_id for item in active_hypotheses}
    unresolved_cwes = sorted(
        set(explicit_cwes) - set(scanner_cwes) - known_hypothesis_ids
    )
    report_id = (
        None
        if finding_record is not None and report_linkage_mismatch
        else getattr(report, "report_id", None)
        if report is not None
        else getattr(finding_record, "last_report_id", None)
    )
    source_report = (
        {
            "report_id": report_id,
            "source_name": getattr(report, "source_name", None),
            "source_sha256": getattr(report, "source_sha256", None),
            "origin_task_id": getattr(report, "origin_task_id", None),
            "origin_task_attempt": getattr(report, "origin_task_attempt", None),
        }
        if report_id is not None
        else None
    )
    evidence_refs = set(
        str(value)
        for value in (finding_context or {}).get("references", [])
        if value
    )
    if report_id is not None:
        evidence_refs.add(f"report:{report_id}")
    for hypothesis in hypotheses:
        evidence_refs.update(hypothesis.evidence_refs)
        evidence_refs.update(hypothesis.contradictory_evidence_refs)

    missing_context: list[str] = []
    if finding_record is not None and report_linkage_mismatch:
        missing_context.append(
            "The Finding's linked report belongs to a different Engagement; "
            "its vulnerability details were excluded."
        )
    if unresolved_cves:
        missing_context.append(
            "No matching CVE candidate details were found in the Finding's latest linked report "
            "for: " + ", ".join(unresolved_cves)
        )
    if unresolved_cwes:
        missing_context.append(
            "No active finding-scoped CWE hypothesis was found for explicit IDs: "
            + ", ".join(unresolved_cwes)
        )
    return {
        "schema_version": 1,
        "engagement_id": engagement_id,
        "finding": finding_context,
        "source_report": source_report,
        "cve": {
            "ids": cve_values,
            "explicit_ids": explicit_cves,
            "scanner_declared_ids": scanner_cves,
            "candidates": cve_candidates,
            "unresolved_ids": unresolved_cves,
        },
        "cwe": {
            "ids": cwe_values,
            "explicit_ids": explicit_cwes,
            "scanner_declared_ids": scanner_cwes,
            "hypotheses": [
                item.model_dump(mode="json") for item in hypotheses
            ],
            "active_hypothesis_ids": [
                item.hypothesis_id for item in active_hypotheses
            ],
            "unresolved_ids": unresolved_cwes,
        },
        "evidence_refs": sorted(evidence_refs),
        "missing_context": missing_context,
        "relationship": (
            "CVE and CWE context are independently sourced. No CVE is inferred from a CWE, "
            "and no CWE is inferred from a CVE."
        ),
        "generation_guidance": build_poc_generation_guidance(
            finding=finding_context,
            cve_ids=cve_values,
            cve_candidates=cve_candidates,
            cwe_ids=cwe_values,
            active_hypotheses=[
                item.model_dump(mode="json") for item in active_hypotheses
            ],
            evidence_refs=sorted(evidence_refs),
            unresolved_cves=unresolved_cves,
            unresolved_cwes=unresolved_cwes,
        ),
        "source_code_retrieved": False,
        "source_code_executed": False,
    }

def _runtime_container_cve_applicability(
    configurations: object,
    components: list[dict[str, object]],
    assets: dict[str, dict[str, object]],
    relationships: list[dict[str, object]],
    *,
    report_id: int | str,
    sbom_source_sha256: str,
) -> list[dict[str, object]]:
    """Evaluate complete NVD trees per container using proven runtime links only."""
    if (
        isinstance(report_id, bool)
        or not str(report_id).isdigit()
        or int(report_id) < 1
        or not isinstance(sbom_source_sha256, str)
        or re.fullmatch(r"[a-f0-9]{64}", sbom_source_sha256) is None
    ):
        return []

    from vre.correlation.cpe import evaluate_nvd_configurations

    components_by_ref: dict[str, dict[str, object]] = {}
    ambiguous_refs: set[str] = set()
    for component in components:
        for field in ("bom_ref", "spdx_id"):
            reference = component.get(field)
            if not isinstance(reference, str) or not reference.strip():
                continue
            if reference in components_by_ref:
                ambiguous_refs.add(reference)
            else:
                components_by_ref[reference] = component
    for reference in ambiguous_refs:
        components_by_ref.pop(reference, None)

    containers: dict[str, dict[str, object]] = {}
    for relationship in relationships:
        if (
            relationship.get("relationship_type") != "runs_component"
            or relationship.get("source") != "runtime_attribution"
            or relationship.get("confidence") != "high"
        ):
            continue
        evidence = relationship.get("evidence")
        if (
            not isinstance(evidence, dict)
            or evidence.get("inference") is not False
            or evidence.get("resolver") != "sbom_docker_runtime_attribution"
            or str(evidence.get("sbom_report_id")) != str(report_id)
            or evidence.get("sbom_source_sha256") != sbom_source_sha256
        ):
            continue
        source_ref = relationship.get("source_ref")
        if not isinstance(source_ref, str) or not source_ref.startswith("runtime-attribution:"):
            continue
        component_evidence = evidence.get("component")
        if not isinstance(component_evidence, dict):
            continue
        component_ref = component_evidence.get("ref")
        if not isinstance(component_ref, str):
            continue
        component = components_by_ref.get(component_ref)
        source_id = relationship.get("source_asset_id")
        target_id = relationship.get("target_asset_id")
        if not isinstance(source_id, str) or not isinstance(target_id, str):
            continue
        container = assets.get(source_id)
        component_asset = assets.get(target_id)
        if (
            not isinstance(container, dict)
            or container.get("asset_type") != "container_instance"
            or not isinstance(component_asset, dict)
            or component_asset.get("asset_type") != "software_component"
            or component is None
            or component_asset.get("canonical_value")
            != _component_asset_identity(ComponentFingerprint.model_validate(component))
        ):
            continue
        entry = containers.setdefault(source_id, {
            "container_asset_id": source_id,
            "container_name": container.get("display_name"),
            "components": {},
            "relationship_ids": [],
        })
        linked = entry["components"]
        assert isinstance(linked, dict)
        linked[component_ref] = component
        ids = entry["relationship_ids"]
        assert isinstance(ids, list)
        relationship_id = relationship.get("relationship_id")
        if isinstance(relationship_id, str):
            ids.append(relationship_id)

    assessments: list[dict[str, object]] = []
    for container_id, entry in sorted(containers.items()):
        linked = entry["components"]
        assert isinstance(linked, dict)
        target_cpes = list(dict.fromkeys(
            cpe
            for component in linked.values()
            if isinstance(component, dict)
            and isinstance(component.get("cpe"), list)
            for cpe in component["cpe"]
            if isinstance(cpe, str)
        ))
        result = evaluate_nvd_configurations(
            configurations, target_cpes, inventory_complete=False
        )
        assessments.append({
            "container_asset_id": container_id,
            "container_name": entry.get("container_name"),
            "status": "candidate_match" if result is True else "unknown",
            "configuration_result": "satisfied" if result is True else "not_proven",
            "assessment_scope": "runtime_container_inventory_nvd_configuration_tree",
            "inventory_completeness": "partial_or_unverified",
            "host_applicability": "unknown",
            "host_applicability_reason": "container_to_host_relationship_not_established",
            "evidence_source": "verified_sbom_docker_runtime_attribution",
            "configuration_tree_sha256": hashlib.sha256(
                json.dumps(configurations, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).hexdigest(),
            "component_refs": sorted(linked),
            "component_count": len(linked),
            "cpe_count": len(target_cpes),
            "runtime_relationship_ids": sorted(set(entry["relationship_ids"])),
        })
    return assessments

def _revision_from_row(row: Any) -> PoCRevisionRecord:
    data = dict(row)
    data["source_reference"] = _json_load(data.pop("source_reference_json"))
    return PoCRevisionRecord.model_validate(data)


def _poc_from_row(row: Any) -> PoCRecord:
    data = dict(row)
    data["cve_ids"] = _json_load(data.pop("cve_ids_json"))
    data["cwe_ids"] = _json_load(data.pop("cwe_ids_json"))
    return PoCRecord.model_validate(data)


def _execution_attempt_from_row(
    row: Any, evidence_record_ids: list[str] | None = None
) -> PoCExecutionAttemptRecord:
    data = dict(row)
    result = data.pop("result_json")
    data["result"] = _json_load(result) if result is not None else None
    data["evidence_record_ids"] = evidence_record_ids or []
    return PoCExecutionAttemptRecord.model_validate(data)


def _insert_revision(connection: Any, revision: PoCRevisionRecord) -> None:
    connection.execute(
        """
        INSERT INTO poc_revisions (
            revision_id, poc_id, revision_number, parent_revision_number,
            source_code, source_sha256, author, rationale, source_reference_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            revision.revision_id, revision.poc_id, revision.revision_number,
            revision.parent_revision_number, revision.source_code, revision.source_sha256,
            revision.author, revision.rationale,
            json.dumps(revision.source_reference, ensure_ascii=False),
            revision.created_at.isoformat(),
        ),
    )


def create_poc(
    *, title: str, purpose: str, origin: PoCOrigin, language: str, source_code: str,
    author: str, runtime: str | None = None, engagement_id: str | None = None,
    finding_id: str | None = None, cve_ids: list[str] | None = None,
    cwe_ids: list[str] | None = None,
    poc_type: PoCType | None = None,
    source_reference: dict[str, object] | None = None,
) -> PoCRecord:
    """Create a PoC identity and its first immutable source revision."""
    title, purpose, author, language = (
        title.strip(), purpose.strip(), author.strip(), language.strip()
    )
    if not title or len(title) > 256:
        raise ValueError("PoC title must contain 1 to 256 characters.")
    if not purpose or len(purpose) > 4000:
        raise ValueError("PoC purpose must contain 1 to 4000 characters.")
    if not author or len(author) > 256:
        raise ValueError("PoC author must contain 1 to 256 characters.")
    if not language or len(language) > 64:
        raise ValueError("PoC language must contain 1 to 64 characters.")
    if not source_code:
        raise ValueError("PoC source must not be empty.")
    if finding_id and not engagement_id:
        raise ValueError("A finding-linked PoC must belong to an Engagement.")
    if engagement_id:
        engagement = get_engagement(engagement_id)
        if engagement is None:
            raise ValueError("Engagement not found.")
        if engagement.status != "active":
            raise ValueError("PoCs cannot be created in a closed Engagement.")
    context = resolve_poc_context(
        engagement_id=engagement_id,
        finding_id=finding_id,
        cve_ids=cve_ids,
        cwe_ids=cwe_ids,
    )
    revision_source_reference = dict(source_reference or {})
    if "aptt_context" in revision_source_reference:
        raise ValueError("The source_reference key 'aptt_context' is reserved by APTT.")
    revision_source_reference["aptt_context"] = context
    now = datetime.now(UTC)
    effective_poc_type: PoCType = poc_type or {
        "generated_diagnostic": "diagnostic",
        "generated_exploit": "exploit",
    }.get(origin, "written")
    record = PoCRecord(
        poc_id=str(uuid4()), title=title, purpose=purpose, origin=origin,
        poc_type=effective_poc_type,
        language=language, runtime=runtime.strip() if runtime else None,
        engagement_id=engagement_id, finding_id=finding_id,
        cve_ids=list(context["cve"]["ids"]),
        cwe_ids=list(context["cwe"]["ids"]),
        current_revision=1, created_by=author, created_at=now, updated_at=now,
    )
    revision = PoCRevisionRecord(
        revision_id=str(uuid4()), poc_id=record.poc_id, revision_number=1,
        source_code=source_code, source_sha256=source_sha256(source_code),
        author=author, source_reference=revision_source_reference, created_at=now,
    )
    with _connect() as connection:
        connection.execute(
            """
            INSERT INTO poc_definitions (
                poc_id, title, purpose, origin, poc_type, language, runtime, engagement_id,
                finding_id, cve_ids_json, cwe_ids_json, current_revision, created_by,
                created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record.poc_id, record.title, record.purpose, record.origin,
                record.poc_type, record.language, record.runtime,
                record.engagement_id, record.finding_id,
                json.dumps(record.cve_ids), json.dumps(record.cwe_ids),
                record.current_revision, record.created_by, now.isoformat(), now.isoformat(),
            ),
        )
        _insert_revision(connection, revision)
    return record


def get_poc(poc_id: str) -> PoCRecord | None:
    with _connect() as connection:
        row = connection.execute(
            "SELECT * FROM poc_definitions WHERE poc_id = ?", (poc_id,)
        ).fetchone()
    return _poc_from_row(row) if row else None


def list_pocs(
    *, engagement_id: str | None = None, finding_id: str | None = None, limit: int = 100
) -> list[PoCRecord]:
    bounded_limit = max(1, min(limit, 500))
    clauses: list[str] = []
    parameters: list[Any] = []
    if engagement_id is not None:
        clauses.append("engagement_id = ?")
        parameters.append(engagement_id)
    if finding_id is not None:
        clauses.append("finding_id = ?")
        parameters.append(finding_id)
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    parameters.append(bounded_limit)
    with _connect() as connection:
        rows = connection.execute(
            f"SELECT * FROM poc_definitions{where} ORDER BY updated_at DESC LIMIT ?",
            parameters,
        ).fetchall()
    return [_poc_from_row(row) for row in rows]


def get_poc_revision(poc_id: str, revision_number: int) -> PoCRevisionRecord | None:
    with _connect() as connection:
        row = connection.execute(
            "SELECT * FROM poc_revisions WHERE poc_id = ? AND revision_number = ?",
            (poc_id, revision_number),
        ).fetchone()
    return _revision_from_row(row) if row else None


def list_poc_revisions(poc_id: str) -> list[PoCRevisionRecord]:
    with _connect() as connection:
        rows = connection.execute(
            "SELECT * FROM poc_revisions WHERE poc_id = ? ORDER BY revision_number DESC",
            (poc_id,),
        ).fetchall()
    return [_revision_from_row(row) for row in rows]


def add_poc_revision(
    poc_id: str, source_code: str, *, author: str, rationale: str,
    source_reference: dict[str, object] | None = None,
) -> PoCRevisionRecord:
    """Append a new immutable revision with a locked parent revision."""
    author, rationale = author.strip(), rationale.strip()
    if not author or len(author) > 256:
        raise ValueError("PoC author must contain 1 to 256 characters.")
    if not rationale or len(rationale) > 4000:
        raise ValueError("Revision rationale must contain 1 to 4000 characters.")
    if not source_code:
        raise ValueError("PoC source must not be empty.")
    now = datetime.now(UTC)
    with _connect() as connection:
        current = connection.execute(
            "SELECT current_revision FROM poc_definitions WHERE poc_id = ? FOR UPDATE",
            (poc_id,),
        ).fetchone()
        if current is None:
            raise ValueError("PoC not found.")
        parent_number = int(current["current_revision"])
        parent_revision = connection.execute(
            """
            SELECT source_reference_json FROM poc_revisions
            WHERE poc_id = ? AND revision_number = ?
            """,
            (poc_id, parent_number),
        ).fetchone()
        if parent_revision is None:
            raise ValueError("Current PoC revision not found.")
        revision_source_reference = dict(
            _json_load(parent_revision["source_reference_json"]) or {}
        )
        if source_reference and "aptt_context" in source_reference:
            raise ValueError("The source_reference key 'aptt_context' is reserved by APTT.")
        revision_source_reference.update(source_reference or {})
        revision = PoCRevisionRecord(
            revision_id=str(uuid4()), poc_id=poc_id,
            revision_number=parent_number + 1, parent_revision_number=parent_number,
            source_code=source_code, source_sha256=source_sha256(source_code),
            author=author, rationale=rationale,
            source_reference=revision_source_reference, created_at=now,
        )
        _insert_revision(connection, revision)
        connection.execute(
            "UPDATE poc_definitions SET current_revision = ?, updated_at = ? WHERE poc_id = ?",
            (revision.revision_number, now.isoformat(), poc_id),
        )
    return revision


def validate_poc(poc_id: str, *, revision_number: int | None = None) -> PoCValidationRecord:
    """Run deterministic, non-executing validation and persist its result."""
    record = get_poc(poc_id)
    if record is None:
        raise ValueError("PoC not found.")
    selected_revision = revision_number or record.current_revision
    revision = get_poc_revision(poc_id, selected_revision)
    if revision is None:
        raise ValueError("PoC revision not found.")
    result = validate_poc_source(
        revision,
        language=record.language,
        title=record.title,
        purpose=record.purpose,
        origin=record.origin,
        poc_type=record.poc_type,
        source_reference=revision.source_reference,
    )
    with _connect() as connection:
        connection.execute(
            """
            INSERT INTO poc_validation_runs (
                validation_id, poc_id, revision_number, result_json, created_at
            ) VALUES (?, ?, ?, ?, ?)
            """,
            (
                result.validation_id, result.poc_id, result.revision_number,
                json.dumps(result.model_dump(mode="json"), ensure_ascii=False),
                result.created_at.isoformat(),
            ),
        )
    return result


def list_poc_validations(poc_id: str) -> list[PoCValidationRecord]:
    with _connect() as connection:
        rows = connection.execute(
            "SELECT result_json FROM poc_validation_runs "
            "WHERE poc_id = ? ORDER BY created_at DESC, validation_id",
            (poc_id,),
        ).fetchall()
    return [
        PoCValidationRecord.model_validate(_json_load(row["result_json"]))
        for row in rows
    ]



def get_poc_execution_attempt_for_task(task_id: str) -> PoCExecutionAttemptRecord | None:
    """Load the unique PoC execution attempt linked to a Worker Task."""
    with _connect() as connection:
        row = connection.execute(
            "SELECT attempt_id FROM poc_execution_attempts WHERE task_id = ?",
            (task_id,),
        ).fetchone()
    return get_poc_execution_attempt(str(row["attempt_id"])) if row is not None else None


def get_poc_execution_attempt(attempt_id: str) -> PoCExecutionAttemptRecord | None:
    """Load one execution attempt with its immutable evidence links."""
    with _connect() as connection:
        row = connection.execute(
            "SELECT * FROM poc_execution_attempts WHERE attempt_id = ?",
            (attempt_id,),
        ).fetchone()
        if row is None:
            return None
        evidence = connection.execute(
            "SELECT evidence_record_id FROM poc_execution_evidence "
            "WHERE attempt_id = ? ORDER BY created_at, evidence_record_id",
            (attempt_id,),
        ).fetchall()
    return _execution_attempt_from_row(
        row, [str(item["evidence_record_id"]) for item in evidence]
    )


def list_poc_execution_attempts(poc_id: str) -> list[PoCExecutionAttemptRecord]:
    """List attempts newest-first, retaining their exact evidence references."""
    with _connect() as connection:
        rows = connection.execute(
            "SELECT * FROM poc_execution_attempts "
            "WHERE poc_id = ? ORDER BY created_at DESC, attempt_id DESC",
            (poc_id,),
        ).fetchall()
        attempts = []
        for row in rows:
            evidence = connection.execute(
                "SELECT evidence_record_id FROM poc_execution_evidence "
                "WHERE attempt_id = ? ORDER BY created_at, evidence_record_id",
                (row["attempt_id"],),
            ).fetchall()
            attempts.append(
                _execution_attempt_from_row(
                    row, [str(item["evidence_record_id"]) for item in evidence]
                )
            )
    return attempts


def list_poc_execution_events(attempt_id: str) -> list[dict[str, object]]:
    """Read immutable lifecycle events for one execution attempt."""
    with _connect() as connection:
        rows = connection.execute(
            "SELECT event_id, attempt_id, event_type, from_status, to_status, actor, "
            "payload_json, created_at FROM poc_execution_events "
            "WHERE attempt_id = ? ORDER BY event_id",
            (attempt_id,),
        ).fetchall()
    return [
        {
            **dict(row),
            "payload": _json_load(row["payload_json"]),
        }
        for row in rows
    ]


def start_poc_execution_attempt(
    poc_id: str,
    *,
    actor: str,
    idempotency_key: str,
    risk_acknowledged: bool,
    acknowledgement_reason: str,
    revision_number: int | None = None,
    execution_mode: str = "operator_mediated",
    runtime_command: str | None = None,
    arguments: list[str] | None = None,
    working_directory: str | None = None,
    timeout_seconds: float | None = None,
) -> PoCExecutionAttemptRecord:
    """Start an explicitly acknowledged attempt against a validated immutable revision."""
    normalized_actor = actor.strip()
    normalized_key = idempotency_key.strip()
    normalized_reason = acknowledgement_reason.strip()
    if not normalized_actor or len(normalized_actor) > 256:
        raise ValueError("PoC execution actor must contain 1 to 256 characters.")
    if not normalized_key or len(normalized_key) > 128:
        raise ValueError("PoC execution idempotency key must contain 1 to 128 characters.")
    if execution_mode not in {"operator_mediated", "worker_queued"}:
        raise ValueError("PoC execution mode must be operator_mediated or worker_queued.")
    if timeout_seconds is not None and (
        isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float))
        or not math.isfinite(timeout_seconds) or timeout_seconds <= 0
    ):
        raise ValueError("PoC execution timeout must be finite and positive.")
    if arguments is not None and (
        not isinstance(arguments, list) or len(arguments) > 256
        or any(not isinstance(item, str) for item in arguments)
    ):
        raise ValueError("PoC execution arguments must be a list of at most 256 strings.")
    if risk_acknowledged is not True:
        raise ValueError("PoC execution requires explicit risk acknowledgement.")
    if not normalized_reason or len(normalized_reason) > 2000:
        raise ValueError("PoC execution acknowledgement requires a reason of 1 to 2000 characters.")

    poc = get_poc(poc_id)
    if poc is None:
        raise ValueError("PoC not found.")
    engagement = (
        get_engagement(poc.engagement_id) if poc.engagement_id is not None else None
    )
    if poc.engagement_id is not None and (
        engagement is None or engagement.status != "active"
    ):
        raise ValueError("PoC execution requires an active Engagement when one is linked.")
    selected_revision = revision_number or poc.current_revision
    revision = get_poc_revision(poc_id, selected_revision)
    if revision is None:
        raise ValueError("PoC revision not found.")
    validation = next(
        (
            item for item in list_poc_validations(poc_id)
            if item.revision_number == selected_revision
            and item.source_sha256 == revision.source_sha256
        ),
        None,
    )
    if validation is None:
        # Keep exact-revision validation provenance, but findings are advisory:
        # static heuristics must never prevent an operator from running their PoC.
        validation = validate_poc(poc_id, revision_number=selected_revision)

    operator_task = None
    if execution_mode == "worker_queued" and (
        poc.finding_id is None or poc.engagement_id is None
    ):
        raise ValueError(
            "Worker-queued PoC execution requires a Finding-linked PoC in an active Engagement."
        )
    if poc.finding_id and poc.engagement_id is not None:
        finding_record = next(
            (
                item for item in get_engagement_findings(poc.engagement_id)
                if item.finding_id == poc.finding_id
            ),
            None,
        )
        target = (
            str(finding_record.finding.host).strip()
            if finding_record is not None and finding_record.finding.host
            else ""
        )
        if target:
            task_key = "poc-" + hashlib.sha256(
                (poc.engagement_id + ":" + normalized_key).encode("utf-8")
            ).hexdigest()
            operator_task = create_task(
                engagement_id=poc.engagement_id,
                task_type="poc_execution",
                target=target,
                action=(
                    ScopeAction.EXPLOIT_EXECUTION
                    if poc.poc_type == "exploit"
                    else ScopeAction.DIAGNOSTIC_VALIDATION
                ),
                tool_id="poc_operator",
                idempotency_key=task_key,
                created_by=normalized_actor,
                input_data={
                    "finding_ids": [poc.finding_id],
                    "poc_id": poc_id,
                    "revision_number": selected_revision,
                    "source_sha256": revision.source_sha256,
                    "validation_id": validation.validation_id,
                    "execution_mode": execution_mode,
                    **({
                        "runtime_command": runtime_command,
                        "arguments": list(arguments or []),
                        "working_directory": working_directory,
                        "timeout_seconds": timeout_seconds,
                    } if execution_mode == "worker_queued" else {}),
                },
                defer_dispatch=True,
            )
            expected_task_input = {
                "finding_ids": [poc.finding_id],
                "poc_id": poc_id,
                "revision_number": selected_revision,
                "source_sha256": revision.source_sha256,
                "validation_id": validation.validation_id,
                "execution_mode": execution_mode,
                **({
                    "runtime_command": runtime_command,
                    "arguments": list(arguments or []),
                    "working_directory": working_directory,
                    "timeout_seconds": timeout_seconds,
                } if execution_mode == "worker_queued" else {}),
            }
            if (
                operator_task.engagement_id != poc.engagement_id
                or operator_task.task_type != "poc_execution"
                or operator_task.tool_id != "poc_operator"
                or operator_task.target != target
                or any(
                    operator_task.input.get(key) != value
                    for key, value in expected_task_input.items()
                )
            ):
                raise ValueError(
                    "PoC execution idempotency key is already bound to another operator Task."
                )
        if execution_mode == "worker_queued" and operator_task is None:
            raise ValueError(
                "Worker-queued PoC execution requires a Finding with a usable host target."
            )

    now = datetime.now(UTC)
    with _connect() as connection:
        if poc.engagement_id is not None:
            locked_engagement = connection.execute(
                "SELECT status FROM engagements WHERE engagement_id = ? FOR UPDATE",
                (poc.engagement_id,),
            ).fetchone()
            if locked_engagement is None or locked_engagement["status"] != "active":
                raise ValueError("PoC execution requires an active linked Engagement.")
        existing = connection.execute(
            "SELECT * FROM poc_execution_attempts "
            "WHERE engagement_id IS NOT DISTINCT FROM ? AND idempotency_key = ?",
            (poc.engagement_id, normalized_key),
        ).fetchone()
        if existing is not None:
            if (
                existing["poc_id"] != poc_id
                or existing["revision_number"] != selected_revision
                or existing["validation_id"] != validation.validation_id
                or existing["acknowledgement_reason"] != normalized_reason
            ):
                raise ValueError("PoC execution idempotency key is bound to another request.")
            existing_evidence = connection.execute(
                "SELECT evidence_record_id FROM poc_execution_evidence "
                "WHERE attempt_id = ? ORDER BY created_at, evidence_record_id",
                (existing["attempt_id"],),
            ).fetchall()
            return _execution_attempt_from_row(
                existing, [str(item["evidence_record_id"]) for item in existing_evidence]
            )
        attempt_id = str(uuid4())
        connection.execute(
            "INSERT INTO poc_execution_attempts ("
            "attempt_id, poc_id, revision_number, engagement_id, finding_id, "
            "validation_id, task_id, idempotency_key, status, actor, "
            "risk_acknowledged, acknowledgement_reason, source_sha256, result_json, "
            "created_at, updated_at, finished_at"
            ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                attempt_id, poc_id, selected_revision, poc.engagement_id,
                poc.finding_id, validation.validation_id,
                operator_task.task_id if operator_task is not None else None, normalized_key,
                "running", normalized_actor, True, normalized_reason,
                revision.source_sha256, None, now.isoformat(), now.isoformat(), None,
            ),
        )
        connection.execute(
            "INSERT INTO poc_execution_events ("
            "attempt_id, event_type, from_status, to_status, actor, payload_json, created_at"
            ") VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                attempt_id, "execution_started", None, "running", normalized_actor,
                json.dumps(
                    {
                        "poc_type": poc.poc_type,
                        "revision_number": selected_revision,
                        "source_sha256": revision.source_sha256,
                        "validation_id": validation.validation_id,
                        "validation_status": validation.status,
                        "task_id": operator_task.task_id if operator_task is not None else None,
                        "risk_acknowledged": True,
                        "acknowledgement_reason": normalized_reason,
                    },
                    ensure_ascii=False,
                ),
                now.isoformat(),
            ),
        )
    if execution_mode == "worker_queued" and operator_task is not None:
        # Publish to the Worker queue only after the durable PoC attempt exists.
        transition_task_record(
            operator_task.task_id, TaskAction.OPERATOR_START, actor=normalized_actor
        )
    result = get_poc_execution_attempt(attempt_id)
    if result is None:
        raise RuntimeError("PoC execution attempt could not be loaded.")
    return result



def _finalize_operator_poc_task(
    task_id: str, *, attempt_id: str, poc_id: str, revision_number: int,
    source_digest: str, validation_id: str, outcome: str, summary: str, actor: str,
) -> None:
    task = get_task(task_id)
    if task is None or task.tool_id != "poc_operator" or task.task_type != "poc_execution":
        raise ValueError("Linked PoC execution Task is missing or has an invalid type.")
    execution_mode = task.input.get("execution_mode", "operator_mediated")
    expected_input = {
        "poc_id": poc_id, "revision_number": revision_number,
        "source_sha256": source_digest, "validation_id": validation_id,
        "execution_mode": execution_mode,
    }
    if any(task.input.get(key) != value for key, value in expected_input.items()):
        raise ValueError("Linked PoC execution Task lineage does not match this attempt.")
    desired = (
        "failed" if outcome == "failed"
        else "cancelled" if outcome == "cancelled"
        else "succeeded"
    )
    if execution_mode == "worker_queued":
        if task.status.value not in {"running", "cancellation_requested", desired}:
            raise ValueError("Worker-queued PoC Task has a conflicting lifecycle state.")
        return
    if task.status.value == "awaiting_operator":
        action = (
            TaskAction.OPERATOR_CANCEL if outcome == "cancelled"
            else TaskAction.OPERATOR_FAIL if outcome == "failed"
            else TaskAction.OPERATOR_COMPLETE
        )
        transition_task_record(
            task_id, action, actor=actor,
            result={"poc_attempt_id": attempt_id, "outcome": outcome, "summary": summary},
            error=summary if outcome == "failed" else None,
            poc_attempt_id=attempt_id,
        )
    elif task.status.value != desired:
        raise ValueError("Linked PoC execution Task has a conflicting final state.")


def claim_poc_execution_process(
    attempt_id: str, *, actor: str, execution_mode: str = "api_process"
) -> bool:
    """Atomically claim the local process slot for one running attempt."""
    normalized_actor = actor.strip()
    if not normalized_actor or len(normalized_actor) > 256:
        raise ValueError("PoC execution actor must contain 1 to 256 characters.")
    if execution_mode not in {"api_process", "worker_process"}:
        raise ValueError("PoC process execution mode is invalid.")
    now = datetime.now(UTC)
    with _connect() as connection:
        attempt = connection.execute(
            "SELECT status FROM poc_execution_attempts WHERE attempt_id = ? FOR UPDATE",
            (attempt_id,),
        ).fetchone()
        if attempt is None:
            raise ValueError("PoC execution attempt not found.")
        if attempt["status"] != "running":
            raise ValueError("PoC execution attempt is no longer running.")
        existing = connection.execute(
            "SELECT 1 FROM poc_execution_events "
            "WHERE attempt_id = ? AND event_type = ?",
            (attempt_id, "execution_process_started"),
        ).fetchone()
        if existing is not None:
            return False
        connection.execute(
            "INSERT INTO poc_execution_events ("
            "attempt_id, event_type, from_status, to_status, actor, payload_json, created_at"
            ") VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                attempt_id,
                "execution_process_started",
                "running",
                "running",
                normalized_actor,
                json.dumps({"execution_mode": execution_mode}, ensure_ascii=False),
                now.isoformat(),
            ),
        )
    return True


def record_poc_execution_result(
    attempt_id: str,
    *,
    outcome: str,
    summary: str,
    actor: str,
    evidence_record_ids: list[str] | None = None,
    task_id: str | None = None,
    process_result: dict[str, object] | None = None,
) -> PoCExecutionAttemptRecord:
    """Finalize an acknowledged attempt and bind only same-Engagement evidence."""
    if outcome not in {"succeeded", "failed", "inconclusive", "cancelled"}:
        raise ValueError("PoC execution outcome is invalid.")
    normalized_actor = actor.strip()
    normalized_summary = summary.strip()
    if not normalized_actor or len(normalized_actor) > 256:
        raise ValueError("PoC execution actor must contain 1 to 256 characters.")
    if not normalized_summary or len(normalized_summary) > 4000:
        raise ValueError("PoC execution result summary must contain 1 to 4000 characters.")
    raw_evidence = evidence_record_ids or []
    if isinstance(raw_evidence, (str, bytes)) or len(raw_evidence) > 100:
        raise ValueError("PoC execution evidence must contain at most 100 record IDs.")
    if any(not isinstance(item, str) or not item.strip() for item in raw_evidence):
        raise ValueError("PoC execution evidence IDs must be non-empty strings.")
    evidence_ids = list(dict.fromkeys(item.strip() for item in raw_evidence))
    if len(evidence_ids) != len(raw_evidence):
        raise ValueError("Duplicate PoC execution evidence IDs are not allowed.")

    process_payload = _poc_execution_process_payload(process_result)
    if process_result is not None:
        process_attempt = get_poc_execution_attempt(attempt_id)
        if process_attempt is None:
            raise ValueError("PoC execution attempt not found.")
        if process_attempt.status != "running":
            evidence_ids.extend(process_attempt.evidence_record_ids)
        elif process_attempt.finding_id and process_attempt.engagement_id:
            try:
                output_evidence = append_evidence_record(
                    process_attempt.engagement_id,
                    subject_kind="finding",
                    subject_id=process_attempt.finding_id,
                    evidence_kind="observation",
                    outcome="observed",
                    source="poc_execution",
                    actor=actor,
                    source_version=process_attempt.source_sha256,
                    task_id=process_attempt.task_id,
                    source_ref=(
                        f"poc://{process_attempt.poc_id}/revision/"
                        f"{process_attempt.revision_number}/execution/{attempt_id}"
                    ),
                    context={
                        "attempt_id": attempt_id,
                        "poc_id": process_attempt.poc_id,
                        "revision_number": process_attempt.revision_number,
                        "source_sha256": process_attempt.source_sha256,
                        **{
                            key: value
                            for key, value in process_payload["process"].items()
                            if key not in {"stdout", "stderr"}
                        },
                    },
                )
            except (OSError, RuntimeError, TypeError, ValueError):
                output_evidence = None
            if output_evidence is not None:
                evidence_ids.append(output_evidence.record_id)
        evidence_ids = list(dict.fromkeys(evidence_ids))

    now = datetime.now(UTC)
    with _connect() as connection:
        attempt = connection.execute(
            "SELECT * FROM poc_execution_attempts WHERE attempt_id = ? FOR UPDATE",
            (attempt_id,),
        ).fetchone()
        if attempt is None:
            raise ValueError("PoC execution attempt not found.")
        selected_task_id = attempt["task_id"]
        if task_id is not None and task_id != selected_task_id:
            raise ValueError("PoC execution result cannot attach an unrelated Task.")
        if attempt["status"] != "running":
            existing_result = (
                _json_load(attempt["result_json"])
                if attempt["result_json"] is not None else None
            )
            existing_evidence_ids = [
                str(row["evidence_record_id"])
                for row in connection.execute(
                    "SELECT evidence_record_id FROM poc_execution_evidence "
                    "WHERE attempt_id = ? ORDER BY created_at, evidence_record_id",
                    (attempt_id,),
                ).fetchall()
            ]
            if (
                attempt["status"] == outcome
                and existing_result == {"summary": normalized_summary, **process_payload}
                and attempt["task_id"] == selected_task_id
                and existing_evidence_ids == evidence_ids
            ):
                if selected_task_id is not None:
                    _finalize_operator_poc_task(
                        selected_task_id, attempt_id=attempt_id,
                        poc_id=str(attempt["poc_id"]),
                        revision_number=int(attempt["revision_number"]),
                        source_digest=str(attempt["source_sha256"]),
                        validation_id=str(attempt["validation_id"]),
                        outcome=outcome, summary=normalized_summary, actor=normalized_actor,
                    )
                return _execution_attempt_from_row(attempt, existing_evidence_ids)
            raise ValueError("PoC execution attempt is already finalized.")
        if selected_task_id is not None:
            task = connection.execute(
                "SELECT engagement_id, status, tool_id, task_type, input_json "
                "FROM tasks WHERE task_id = ?",
                (selected_task_id,),
            ).fetchone()
            if task is None or task["engagement_id"] != attempt["engagement_id"]:
                raise ValueError("PoC execution Task must belong to the same Engagement.")
            task_input = _json_load(task["input_json"])
            if (
                task["tool_id"] != "poc_operator"
                or task["task_type"] != "poc_execution"
                or not isinstance(task_input, dict)
                or task_input.get("poc_id") != attempt["poc_id"]
                or task_input.get("revision_number") != attempt["revision_number"]
                or task_input.get("source_sha256") != attempt["source_sha256"]
                or task_input.get("validation_id") != attempt["validation_id"]
            ):
                raise ValueError("PoC execution Task lineage does not match this attempt.")
            allowed_task_statuses = {"awaiting_operator", "succeeded", "failed", "cancelled"}
            if isinstance(task_input, dict) and task_input.get("execution_mode") == "worker_queued":
                allowed_task_statuses.update({"running", "cancellation_requested"})
            if task["status"] not in allowed_task_statuses:
                raise ValueError(
                    "PoC execution Task must await operator completion, run under "
                    "its Worker lease, or be finalized."
                )
        if attempt["task_id"] and selected_task_id != attempt["task_id"]:
            raise ValueError("PoC execution attempt is already bound to another Task.")
        if evidence_ids and attempt["engagement_id"] is None:
            raise ValueError(
                "Standalone PoC execution cannot attach Engagement-scoped Evidence."
            )
        for evidence_id in evidence_ids:
            evidence = connection.execute(
                "SELECT source, context_json, task_id FROM evidence_records "
                "WHERE engagement_id = ? AND record_id = ?",
                (attempt["engagement_id"], evidence_id),
            ).fetchone()
            if evidence is None:
                raise ValueError(
                    f"Evidence record is missing from this Engagement: {evidence_id}"
                )
            evidence_context = _json_load(evidence["context_json"])
            if (
                evidence["source"] != "poc_execution"
                or not isinstance(evidence_context, dict)
                or evidence_context.get("attempt_id") != attempt_id
            ):
                raise ValueError(
                    "PoC execution Evidence must identify this attempt in its "
                    "poc_execution source context."
                )
            if selected_task_id is not None and evidence["task_id"] != selected_task_id:
                raise ValueError(
                    "PoC execution evidence must reference the selected execution Task."
                )
            if selected_task_id is None and evidence["task_id"] is not None:
                raise ValueError(
                    "Task-backed PoC execution Evidence requires the matching Task ID."
                )
            connection.execute(
                "INSERT INTO poc_execution_evidence "
                "(attempt_id, engagement_id, evidence_record_id, created_at) "
                "VALUES (?, ?, ?, ?)",
                (
                    attempt_id, attempt["engagement_id"], evidence_id, now.isoformat()
                ),
            )
        result_payload = {"summary": normalized_summary, **process_payload}
        connection.execute(
            "UPDATE poc_execution_attempts SET status = ?, task_id = ?, "
            "result_json = ?, updated_at = ?, finished_at = ? WHERE attempt_id = ?",
            (
                outcome, selected_task_id,
                json.dumps(result_payload, ensure_ascii=False),
                now.isoformat(), now.isoformat(), attempt_id,
            ),
        )
        connection.execute(
            "INSERT INTO poc_execution_events ("
            "attempt_id, event_type, from_status, to_status, actor, payload_json, created_at"
            ") VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                attempt_id, "execution_result_recorded", "running", outcome,
                normalized_actor,
                json.dumps(
                    {
                        "summary": normalized_summary,
                        "task_id": selected_task_id,
                        "evidence_record_ids": evidence_ids,
                        "process_exit_code": (
                            process_payload.get("process", {}).get("exit_code")
                            if process_payload else None
                        ),
                    },
                    ensure_ascii=False,
                ),
                now.isoformat(),
            ),
        )
    if selected_task_id is not None:
        _finalize_operator_poc_task(
            selected_task_id, attempt_id=attempt_id,
            poc_id=str(attempt["poc_id"]),
            revision_number=int(attempt["revision_number"]),
            source_digest=str(attempt["source_sha256"]),
            validation_id=str(attempt["validation_id"]),
            outcome=outcome, summary=normalized_summary, actor=normalized_actor,
        )
    result = get_poc_execution_attempt(attempt_id)
    if result is None:
        raise RuntimeError("Finalized PoC execution attempt could not be loaded.")
    return result


def generate_diagnostic_pocs_for_finding(
    *,
    engagement_id: str,
    finding_id: str,
    author: str,
    timeout_seconds: int = 10,
    parameter_name: str | None = None,
    reflection_marker: str | None = None,
) -> dict[str, object]:
    """Generate supported diagnostic PoCs from scanner-declared or active CWE context.

    CVE identifiers are retained as independent provenance only. A CVE never selects
    a diagnostic template. Unknown CWEs and missing template inputs are reported rather
    than guessed; generated source is persisted but never executed or sent to a target.
    """
    from vre.poc_generation import build_diagnostic_poc_source

    context = resolve_poc_context(
        engagement_id=engagement_id,
        finding_id=finding_id,
    )
    finding = context.get("finding")
    if not isinstance(finding, dict):
        raise ValueError("The selected Finding has no resolvable context.")
    cwe_context = context.get("cwe", {})
    cve_context = context.get("cve", {})
    cwe_ids = list(cwe_context.get("ids", [])) if isinstance(cwe_context, dict) else []
    cve_ids = list(cve_context.get("ids", [])) if isinstance(cve_context, dict) else []

    template_cwes: dict[str, set[str]] = {
        "http_reflected_marker": {"CWE-79"},
        "http_security_headers": {"CWE-693"},
        "http_cookie_flags": {"CWE-614", "CWE-1004"},
        "http_cors_origin": {"CWE-942"},
    }
    selected: dict[str, list[str]] = {}
    skipped: list[dict[str, object]] = []
    for template, supported_cwes in template_cwes.items():
        matches = sorted(set(cwe_ids).intersection(supported_cwes))
        if not matches:
            continue
        if template == "http_reflected_marker":
            if not parameter_name:
                skipped.append({
                    "template": template,
                    "cwe_ids": matches,
                    "reason": "A query parameter name is required; APTT will not guess it.",
                    "required_inputs": ["parameter_name"],
                })
                continue
            if re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", parameter_name.strip()) is None:
                skipped.append({
                    "template": template,
                    "cwe_ids": matches,
                    "reason": "The supplied query parameter name is invalid.",
                    "required_inputs": ["valid_parameter_name"],
                })
                continue
        selected[template] = matches

    supported_ids = set().union(*template_cwes.values())
    unsupported = sorted(set(cwe_ids) - supported_ids)
    if unsupported:
        skipped.append({
            "template": None,
            "cwe_ids": unsupported,
            "reason": "No deterministic diagnostic template is currently mapped to these CWEs.",
        })
    if not cwe_ids:
        skipped.append({
            "template": None,
            "cwe_ids": [],
            "reason": "The Finding has no scanner-declared or active CWE context.",
        })

    generated_records: list[dict[str, object]] = []
    for template, matched_cwes in selected.items():
        generated = build_diagnostic_poc_source(
            template=template,
            timeout_seconds=timeout_seconds,
            parameter_name=parameter_name if template == "http_reflected_marker" else None,
            reflection_marker=(
                reflection_marker if template == "http_reflected_marker" else None
            ),
            cwe_ids=matched_cwes,
        )
        finding_title = str(finding.get("title") or "Finding")
        title = f"{finding_title[:180]} — {template.replace('_', ' ')}"
        purpose = str(generated["validation_contract"]["objective"])
        context_snapshot = {
            "engagement_id": engagement_id,
            "finding_id": finding_id,
            "cve_ids": cve_ids,
            "cwe_ids": matched_cwes,
            "evidence_refs": list(context.get("evidence_refs", [])),
            "missing_context": list(context.get("missing_context", [])),
            "relationship": context.get("relationship"),
        }
        record = create_poc(
            title=title[:256],
            purpose=purpose,
            origin="generated_diagnostic",
            poc_type="diagnostic",
            language="python",
            source_code=str(generated["source_code"]),
            author=author,
            engagement_id=engagement_id,
            finding_id=finding_id,
            cve_ids=cve_ids,
            cwe_ids=matched_cwes,
            source_reference={
                "generator": generated["generator"],
                "generator_version": generated["generator_version"],
                "template": template,
                "parameters": generated["parameters"],
                "execution_note": generated["execution_note"],
                "usage_guide": generated["usage_guide"],
                "validation_contract": generated["validation_contract"],
                "finding_context": context_snapshot,
            },
        )
        revision = next(
            item for item in list_poc_revisions(record.poc_id)
            if item.revision_number == record.current_revision
        )
        validation = validate_poc(
            record.poc_id, revision_number=record.current_revision
        )
        generated_records.append({
            "template": template,
            "cwe_ids": matched_cwes,
            "poc": record.model_dump(mode="json"),
            "revision": revision.model_dump(mode="json"),
            "validation": validation.model_dump(mode="json"),
        })

    return {
        "engagement_id": engagement_id,
        "finding": finding,
        "cve_context": cve_context,
        "cwe_context": cwe_context,
        "generation_guidance": context.get("generation_guidance"),
        "generated": generated_records,
        "skipped": skipped,
        "execution_performed": False,
        "network_requests_performed": 0,
        "source_code_executed": False,
    }



def generate_vulnerability_poc_templates_for_finding(
    *, engagement_id: str, finding_id: str, author: str,
) -> dict[str, object]:
    """Generate one editable, context-specific template per Finding CWE and CVE."""
    from vre.cwe_intelligence import cwe_template_profiles
    from vre.poc_generation import build_vulnerability_poc_template

    context = resolve_poc_context(engagement_id=engagement_id, finding_id=finding_id)
    finding = context.get("finding")
    if not isinstance(finding, dict):
        raise ValueError("The selected Finding has no resolvable context.")
    cve_context = context.get("cve", {})
    cwe_context = context.get("cwe", {})
    cve_ids = list(cve_context.get("ids", [])) if isinstance(cve_context, dict) else []
    cwe_ids = list(cwe_context.get("ids", [])) if isinstance(cwe_context, dict) else []
    candidates = {
        str(item.get("cve_id")): item
        for item in (cve_context.get("candidates", []) if isinstance(cve_context, dict) else [])
        if isinstance(item, dict) and item.get("cve_id")
    }
    templates: list[tuple[str, dict[str, object] | None, dict[str, object] | None]] = [
        (str(profile["template_id"]), profile, None)
        for profile in cwe_template_profiles(cwe_ids)
    ]
    templates.extend(
        (cve_id.lower().replace("-", "_"), None, candidates.get(cve_id, {"cve_id": cve_id}))
        for cve_id in cve_ids
    )
    if not templates:
        templates.append((
            "finding_context",
            {
                "template_id": "finding_context",
                "label": str(finding.get("title") or "Finding context"),
                "domain": "general",
                "catalog_status": "finding_context",
                "validation_guidance": (
                    "Define the exact reproduction request and expected behavior "
                    "from the Finding's evidence."
                ),
                "required_evidence": list(context.get("missing_context", [])),
            },
            None,
        ))
    finding_context = {
        "engagement_id": engagement_id,
        "finding_id": finding_id,
        "finding": finding,
        "cve_ids": cve_ids,
        "cwe_ids": cwe_ids,
        "evidence_refs": list(context.get("evidence_refs", [])),
        "missing_context": list(context.get("missing_context", [])),
        "source_report": context.get("source_report"),
    }
    generated_records: list[dict[str, object]] = []
    for template_id, cwe_profile, cve_candidate in templates:
        generated = build_vulnerability_poc_template(
            cwe_profile=cwe_profile, cve_candidate=cve_candidate,
        )
        record_cwes = [str(cwe_profile["cwe_id"])] if cwe_profile else []
        record_cves = [str(cve_candidate["cve_id"])] if cve_candidate else []
        record = create_poc(
            title=f"{str(finding.get('title') or 'Finding')[:160]} — {template_id}"[:256],
            purpose=str(generated["validation_contract"]["objective"]),
            origin="generated_diagnostic",
            poc_type="diagnostic",
            language="python",
            source_code=str(generated["source_code"]),
            author=author,
            engagement_id=engagement_id,
            finding_id=finding_id,
            cve_ids=record_cves,
            cwe_ids=record_cwes,
            source_reference={
                "generator": generated["generator"],
                "generator_version": generated["generator_version"],
                "template": generated["template"],
                "parameters": generated["parameters"],
                "execution_note": generated["execution_note"],
                "usage_guide": generated["usage_guide"],
                "validation_contract": generated["validation_contract"],
                "finding_context": finding_context,
            },
        )
        revision = next(
            item for item in list_poc_revisions(record.poc_id)
            if item.revision_number == record.current_revision
        )
        validation = validate_poc(record.poc_id, revision_number=record.current_revision)
        generated_records.append({
            "template": template_id,
            "cve_ids": record_cves,
            "cwe_ids": record_cwes,
            "poc": record.model_dump(mode="json"),
            "revision": revision.model_dump(mode="json"),
            "validation": validation.model_dump(mode="json"),
        })
    return {
        "engagement_id": engagement_id,
        "finding": finding,
        "cve_context": cve_context,
        "cwe_context": cwe_context,
        "generation_guidance": context.get("generation_guidance"),
        "generated": generated_records,
        "generated_count": len(generated_records),
        "execution_performed": False,
        "network_requests_performed": 0,
    }


def generate_exploit_poc_scaffold_for_finding(
    *,
    engagement_id: str,
    finding_id: str,
    author: str,
) -> dict[str, object]:
    """Create an editable exploit-development scaffold linked to a Finding.

    The scaffold does not infer a working exploit from a CVE/CWE, and it performs
    no target requests or source execution. Operators implement the proof manually
    in the normal revision editor after confirming the affected product and version.
    """
    from vre.poc_generation import build_exploit_poc_scaffold

    context = resolve_poc_context(
        engagement_id=engagement_id,
        finding_id=finding_id,
    )
    finding = context.get("finding")
    if not isinstance(finding, dict):
        raise ValueError("The selected Finding has no resolvable context.")
    cwe_context = context.get("cwe", {})
    cve_context = context.get("cve", {})
    cwe_ids = list(cwe_context.get("ids", [])) if isinstance(cwe_context, dict) else []
    cve_ids = list(cve_context.get("ids", [])) if isinstance(cve_context, dict) else []
    finding_title = str(finding.get("title") or "Finding")
    finding_context = {
        "engagement_id": engagement_id,
        "finding_id": finding_id,
        "finding": finding,
        "source_report": context.get("source_report"),
        "generation_guidance": context.get("generation_guidance"),
        "cve_ids": cve_ids,
        "cwe_ids": cwe_ids,
        "evidence_refs": list(context.get("evidence_refs", [])),
        "missing_context": list(context.get("missing_context", [])),
        "relationship": context.get("relationship"),
    }
    generated = build_exploit_poc_scaffold(
        cve_ids=cve_ids,
        cwe_ids=cwe_ids,
        finding_context=finding_context,
    )
    title = f"{finding_title[:180]} — exploit development scaffold"
    purpose = str(generated["validation_contract"]["objective"])
    record = create_poc(
        title=title[:256],
        purpose=purpose,
        origin="generated_exploit",
        poc_type="exploit",
        language="python",
        source_code=str(generated["source_code"]),
        author=author,
        engagement_id=engagement_id,
        finding_id=finding_id,
        cve_ids=cve_ids,
        cwe_ids=cwe_ids,
        source_reference={
            "generator": generated["generator"],
            "generator_version": generated["generator_version"],
            "template": generated["template"],
            "parameters": generated["parameters"],
            "execution_note": generated["execution_note"],
            "usage_guide": generated["usage_guide"],
            "validation_contract": generated["validation_contract"],
            "finding_context": finding_context,
        },
    )
    revision = next(
        item for item in list_poc_revisions(record.poc_id)
        if item.revision_number == record.current_revision
    )
    validation = validate_poc(
        record.poc_id, revision_number=record.current_revision
    )
    return {
        "engagement_id": engagement_id,
        "finding": finding,
        "cve_context": cve_context,
        "cwe_context": cwe_context,
        "poc": record.model_dump(mode="json"),
        "revision": revision.model_dump(mode="json"),
        "validation": validation.model_dump(mode="json"),
        "generation": {
            key: value for key, value in generated.items()
            if key != "source_code"
        },
        "execution_performed": False,
        "network_requests_performed": 0,
        "source_code_executed": False,
        "operator_editable": True,
    }
