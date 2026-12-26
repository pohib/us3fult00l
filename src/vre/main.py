"""APTT command-line interface and API server launcher."""

import argparse
import asyncio
import getpass
import hashlib
import ipaddress
import json
import os
import socket
import sys
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path
from typing import TextIO
from uuid import uuid4

import uvicorn

from vre.cli.branding import (
    get_version,
    print_banner,
    print_project_info,
)
from vre.comparison import compare_reports
from vre.config import settings
from vre.core.evidence_resolver import resolve_core_evidence_sources
from vre.core.exceptions import ScanParseError
from vre.core.models import MAX_SCAN_INPUT_CHARS, ResearchReport
from vre.core.operations import (
    build_campaign_operation_candidates,
    build_operation_plan,
    list_core_operations,
    list_stage_operations,
)
from vre.core.scope import ScopeAction, ScopePolicy, ScopeRequest
from vre.core.task_attempts import build_task_attempt_history
from vre.core.task_handoff import handoff_core_operation_plan
from vre.core.tasks import TaskAction, TaskStatus
from vre.input.docker import parse_docker_inspect_json
from vre.input.docker_image import parse_docker_image_inspect_json
from vre.input.kubernetes import (
    correlate_kubernetes_audit_events,
    correlate_kubernetes_workload_changes,
    diff_kubernetes_workload_templates,
    parse_kubernetes_audit_events_json,
    parse_kubernetes_inventory_json,
)
from vre.input.kubernetes_analysis import (
    KUBERNETES_ANALYZER_VERSION,
    analyze_kubernetes_assessment,
)
from vre.input.kubernetes_audit_chain import correlate_kubernetes_controller_audit_chains
from vre.input.kubernetes_rbac import summarize_kubernetes_privilege_analysis
from vre.storage import (
    add_asset_observation,
    add_asset_relationship,
    add_task_dependencies,
    create_engagement,
    create_project,
    create_task,
    get_asset,
    get_core_operation_plan,
    get_engagement,
    get_engagement_findings,
    get_engagement_recommendations,
    get_engagement_report_source,
    get_engagement_sbom_document,
    get_engagement_task_dependency_graph,
    get_engagement_timeline,
    get_kubernetes_assessment_analysis,
    get_project,
    get_report,
    get_scope_policy,
    get_task,
    get_task_artifact,
    get_task_queue_overview,
    import_docker_image_inventory,
    import_docker_inventory,
    import_kubernetes_inventory,
    list_all_engagement_core_operation_handoffs,
    list_all_engagement_core_operation_refreshes,
    list_asset_observations,
    list_asset_relationships,
    list_assets,
    list_core_operation_handoffs,
    list_core_operation_plans,
    list_core_operation_task_results,
    list_core_task_artifact_reviews,
    list_engagement_asset_observations,
    list_engagement_stealth_strategy_events,
    list_engagements,
    list_finding_events,
    list_kubernetes_assessment_analyses,
    list_projects,
    list_reports,
    list_scope_decisions,
    list_scope_policy_history,
    list_task_artifacts,
    list_task_dependencies,
    list_task_events,
    list_tasks,
    recommendation_exists,
    record_scope_decision,
    resolve_core_task_artifact_evidence,
    review_core_task_artifact,
    save_core_operation_plan,
    save_kubernetes_assessment_analysis,
    save_scope_policy,
    set_engagement_status,
    set_project_status,
    transition_task_record,
    update_engagement_stealth_strategy,
    update_finding_status,
    update_recommendation_status,
)
from vre.tools.integrations import create_default_adapter_registry
from vre.tools.registry import create_default_tool_registry
from vre.worker import TaskWorker, WorkerConfig


class APTTArgumentParser(argparse.ArgumentParser):
    """Keep help output fast and free of animated branding."""

    def print_help(self, file: TextIO | None = None) -> None:
        super().print_help(file)


def _build_parser() -> argparse.ArgumentParser:
    parser = APTTArgumentParser(
        prog="aptt",
        description="Automated Penetration Testing Toolkit — standalone CLI and local API.",
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {get_version()}"
    )
    subparsers = parser.add_subparsers(dest="command")
    subparsers.add_parser(
        "info", help="Display APTT project information and terminal banner."
    )
    subparsers.add_parser("shell", help="Open the interactive command shell.")
    subparsers.add_parser("tui", help="Open the Textual Operator Workspace.")
    manual = subparsers.add_parser(
        "manual",
        help="Start read-only operator command guidance and output import in CLI Shell.",
    )
    manual.add_argument(
        "stage_id",
        nargs="?",
        choices=(
            "engagement_setup", "external_reconnaissance", "vulnerability_research",
            "poc_engineering", "initial_access", "internal_reconnaissance",
            "privilege_escalation_research", "persistence_research",
            "post_exploitation_research", "lateral_movement_pivot_research",
            "cleanup_recovery", "reporting",
        ),
    )

    kb = subparsers.add_parser(
        "kb", help="Browse and validate the offline APTT Knowledge Base."
    )
    kb_sub = kb.add_subparsers(dest="kb_action")
    kb_sub.add_parser("categories", help="List knowledge-base categories.")
    kb_search = kb_sub.add_parser("search", help="Search articles offline.")
    kb_search.add_argument("query")
    kb_search.add_argument("--category")
    kb_search.add_argument("--tag")
    kb_search.add_argument("--limit", type=int, default=20)
    kb_search.add_argument("--json", action="store_true")
    kb_show = kb_sub.add_parser("show", help="Display one article by KB ID or relative path.")
    kb_show.add_argument("identifier")
    kb_show.add_argument("--json", action="store_true")
    kb_sources = kb_sub.add_parser("sources", help="List source records for one article.")
    kb_sources.add_argument("identifier")
    kb_sources.add_argument("--json", action="store_true")
    kb_validate = kb_sub.add_parser("validate", help="Validate article metadata and local links.")
    kb_validate.add_argument("--json", action="store_true")


    poc = subparsers.add_parser(
        "poc", help="Manage PoC source, immutable revisions and validation."
    )
    poc_sub = poc.add_subparsers(dest="poc_action", required=True)
    poc_create = poc_sub.add_parser("create", help="Create a PoC from a local source file.")
    poc_create.add_argument("--title", required=True)
    poc_create.add_argument("--purpose", required=True)
    poc_create.add_argument("--language", required=True)
    poc_create.add_argument("--source", required=True, help="Local source file; never executed.")
    poc_create.add_argument("--author", default=getpass.getuser())
    poc_create.add_argument("--origin", choices=(
        "user_authored", "imported", "generated_diagnostic", "generated_exploit"
    ), default="user_authored")
    poc_create.add_argument("--runtime")
    poc_create.add_argument("--engagement-id")
    poc_create.add_argument("--finding-id")
    poc_create.add_argument("--cve", action="append", default=[])
    poc_create.add_argument("--cwe", action="append", default=[])
    poc_create.add_argument(
        "--validation-contract-json",
        help="JSON object describing diagnostic bounds or exploit usage/risk requirements.",
    )
    poc_create.add_argument("--json", action="store_true")
    poc_generate = poc_sub.add_parser(
        "generate-diagnostic",
        help="Generate a deterministic HTTP diagnostic PoC source without executing it.",
    )
    poc_generate.add_argument(
        "--template", choices=(
            "http_status", "http_header", "http_body_marker", "http_reflected_marker",
            "http_security_headers", "http_cookie_flags", "http_cors_origin"
        ),
        required=True,
    )
    poc_generate.add_argument("--title", required=True)
    poc_generate.add_argument("--purpose", required=True)
    poc_generate.add_argument("--author", default=getpass.getuser())
    poc_generate.add_argument("--engagement-id")
    poc_generate.add_argument("--finding-id")
    poc_generate.add_argument("--cve", action="append", default=[])
    poc_generate.add_argument("--cwe", action="append", default=[])
    poc_generate.add_argument("--timeout", type=int, default=10)
    poc_generate.add_argument("--expected-status", type=int, default=200)
    poc_generate.add_argument("--header-name")
    poc_generate.add_argument("--header-value")
    poc_generate.add_argument("--body-marker")
    poc_generate.add_argument("--parameter-name")
    poc_generate.add_argument("--reflection-marker")
    poc_generate.add_argument("--json", action="store_true")
    poc_from_finding = poc_sub.add_parser(
        "generate-from-finding",
        help="Generate supported diagnostic PoCs from a Finding's declared CWE context.",
    )
    poc_from_finding.add_argument("--engagement-id")
    poc_from_finding.add_argument("--finding-id", required=True)
    poc_from_finding.add_argument("--author", default=getpass.getuser())
    poc_from_finding.add_argument("--timeout", type=int, default=10)
    poc_from_finding.add_argument("--parameter-name")
    poc_from_finding.add_argument("--reflection-marker")
    poc_exploit_from_finding = poc_sub.add_parser(
        "generate-exploit-from-finding",
        help="Create an editable exploit-development scaffold from Finding provenance.",
    )
    poc_exploit_from_finding.add_argument("--engagement-id")
    poc_exploit_from_finding.add_argument("--finding-id", required=True)
    poc_exploit_from_finding.add_argument("--author", default=getpass.getuser())
    poc_exploit_from_finding.add_argument("--json", action="store_true")
    poc_source = poc_sub.add_parser(
        "source", help="Inspect and import public PoC source from allowlisted GitHub URLs."
    )
    poc_source_sub = poc_source.add_subparsers(dest="poc_source_action", required=True)
    poc_source_search = poc_source_sub.add_parser(
        "search", help="Search GitHub repositories for unverified PoC research leads."
    )
    poc_source_search.add_argument("--cve", action="append", default=[])
    poc_source_search.add_argument("--cwe", action="append", default=[])
    poc_source_search.add_argument("--term", action="append", default=[])
    poc_source_search.add_argument("--limit", type=int, default=20)
    poc_source_search.add_argument("--timeout", type=int, default=10)
    poc_source_search.add_argument("--json", action="store_true")
    poc_source_applicability = poc_source_sub.add_parser(
        "applicability",
        help="Compare source claims with explicit target evidence; never infer exploitability.",
    )
    poc_source_applicability.add_argument("--source-claims-json", required=True)
    poc_source_applicability.add_argument("--target-evidence-json", required=True)
    poc_source_applicability.add_argument("--json", action="store_true")
    poc_source_inspect = poc_source_sub.add_parser(
        "inspect", help="Fetch and statically review a public source without importing it."
    )
    poc_source_inspect.add_argument("url")
    poc_source_inspect.add_argument("--timeout", type=int, default=10)
    poc_source_inspect.add_argument("--json", action="store_true")
    poc_source_import = poc_source_sub.add_parser(
        "import", help="Import a source after explicit source and license review."
    )
    poc_source_import.add_argument("url")
    poc_source_import.add_argument("--title", required=True)
    poc_source_import.add_argument("--purpose", required=True)
    poc_source_import.add_argument("--author", default=getpass.getuser())
    poc_source_import.add_argument(
        "--type", choices=("diagnostic", "exploit", "written"), required=True
    )
    poc_source_import.add_argument(
        "--acknowledge-source-review", action="store_true", required=True
    )
    poc_source_import.add_argument(
        "--acknowledge-license-review", action="store_true", required=True
    )
    poc_source_import.add_argument("--expected-source-sha256", required=True)
    poc_source_import.add_argument("--expected-license-spdx-id", required=True)
    poc_source_import.add_argument("--timeout", type=int, default=10)
    poc_source_import.add_argument("--engagement-id")
    poc_source_import.add_argument("--finding-id")
    poc_source_import.add_argument("--cve", action="append", default=[])
    poc_source_import.add_argument("--cwe", action="append", default=[])
    poc_source_import.add_argument("--json", action="store_true")
    poc_list = poc_sub.add_parser("list", help="List managed PoCs.")
    poc_list.add_argument("--engagement-id")
    poc_list.add_argument("--finding-id")
    poc_list.add_argument("--json", action="store_true")
    poc_show = poc_sub.add_parser("show", help="Show one PoC and its revision history.")
    poc_show.add_argument("poc_id")
    poc_show.add_argument("--json", action="store_true")
    poc_context = poc_sub.add_parser(
        "context",
        help="Resolve independent CVE/CWE context for a Finding or explicit identifiers.",
    )
    poc_context.add_argument("--engagement-id")
    poc_context.add_argument("--finding-id")
    poc_context.add_argument("--cve", action="append", default=[])
    poc_context.add_argument("--cwe", action="append", default=[])
    poc_context.add_argument("--json", action="store_true")
    poc_revise = poc_sub.add_parser("revise", help="Append an immutable source revision.")
    poc_revise.add_argument("poc_id")
    poc_revise.add_argument("--source", required=True)
    poc_revise.add_argument("--author", default=getpass.getuser())
    poc_revise.add_argument("--rationale", required=True)
    poc_revise.add_argument(
        "--validation-contract-json",
        help="Replace the generated diagnostic/exploit validation contract.",
    )
    poc_revise.add_argument("--json", action="store_true")
    poc_edit = poc_sub.add_parser(
        "edit", help="Open the current PoC source in $VISUAL/$EDITOR and save operator changes."
    )
    poc_edit.add_argument("poc_id")
    poc_edit.add_argument("--author", default=getpass.getuser())
    poc_edit.add_argument("--rationale", default="Operator-edited PoC source")
    poc_edit.add_argument("--editor", help="Editor command; defaults to $VISUAL or $EDITOR.")
    poc_edit.add_argument("--json", action="store_true")
    poc_validate = poc_sub.add_parser(
        "validate", help="Run non-executing static validation."
    )
    poc_validate.add_argument("poc_id")
    poc_validate.add_argument("--revision", type=int)
    poc_validate.add_argument("--json", action="store_true")
    poc_start = poc_sub.add_parser(
        "start",
        help="Create an acknowledged execution attempt; source code is not executed by the CLI.",
    )
    poc_start.add_argument("poc_id")
    poc_start.add_argument("--actor", default=getpass.getuser())
    poc_start.add_argument("--idempotency-key", required=True)
    poc_start.add_argument("--acknowledge-risk", action="store_true", required=True)
    poc_start.add_argument("--reason", required=True)
    poc_start.add_argument("--revision", type=int)
    poc_start.add_argument("--json", action="store_true")
    poc_result = poc_sub.add_parser(
        "result", help="Record an operator-reported result and linked Evidence."
    )
    poc_result.add_argument("attempt_id")
    poc_result.add_argument("--outcome", choices=(
        "succeeded", "failed", "inconclusive", "cancelled"
    ), required=True)
    poc_result.add_argument("--summary", required=True)
    poc_result.add_argument("--actor", default=getpass.getuser())
    poc_result.add_argument("--task-id")
    poc_result.add_argument("--evidence-id", action="append", default=[])
    poc_result.add_argument("--json", action="store_true")
    poc_run = poc_sub.add_parser(
        "run",
        help="Execute an exact PoC revision with its configured or operator-supplied runtime.",
    )
    poc_run.add_argument("poc_id")
    poc_run.add_argument("--revision", type=int)
    poc_run.add_argument("--runtime", help="Runtime command, parsed as argv without a shell.")
    poc_run.add_argument("--arg", action="append", default=[], help="Argument passed to the PoC; repeat as needed.")
    poc_run.add_argument("--cwd", help="Working directory for the PoC process.")
    poc_run.add_argument("--timeout", type=float, help="Optional process timeout in seconds.")
    poc_run.add_argument("--actor", default=getpass.getuser())
    poc_run.add_argument("--idempotency-key")
    poc_run.add_argument("--acknowledge-risk", action="store_true", required=True)
    poc_run.add_argument("--reason", default="Operator initiated PoC execution.")
    poc_run.add_argument("--json", action="store_true")

    analyze = subparsers.add_parser(
        "analyze",
        help="Parse scan output and produce a structured report.",
    )
    analyze.add_argument(
        "input",
        nargs="?",
        default="-",
        help="Input file path; use '-' or omit it to read from stdin.",
    )
    analyze.add_argument(
        "--format",
        choices=(
            "auto", "source_code", "nmap", "nmap_xml", "nmap_grepable", "nessus_xml", "zap_xml",
            "nuclei_jsonl", "nuclei_json", "nuclei_text", "sarif", "trivy_json",
            "sqlmap_text", "whatweb_json", "masscan_json", "openvas_xml", "nikto_text",
            "burp_xml", "grype_json", "osv_scanner_json", "cyclonedx_json", "spdx_json", "json",
        ),
        default="auto",
        help="Input format (default: auto-detect).",
    )
    analyze.add_argument(
        "--output",
        "-o",
        help="Write the JSON report to this path instead of stdout.",
    )
    analyze.add_argument(
        "--paste",
        action="store_true",
        help="Paste multiline scanner output interactively; finish with a line containing .end.",
    )
    analyze.add_argument(
        "--no-enrich",
        action="store_true",
        help="Skip all online CVE and PoC enrichment.",
    )
    analyze.add_argument(
        "--json",
        action="store_true",
        help="Print the full JSON report to stdout.",
    )

    analyze.add_argument(
        "--no-store", action="store_true",
        help="Do not save this report in local history.",
    )
    analyze.add_argument(
        "--engagement-id",
        help="Attach the report to an existing active engagement.",
    )

    history = subparsers.add_parser("history", help="Browse locally saved reports.")
    history_sub = history.add_subparsers(dest="history_action")
    history_list = history_sub.add_parser("list", help="List recent reports (default).")
    history_list.add_argument("--engagement-id", help="Filter reports to one engagement.")
    show = history_sub.add_parser("show", help="Show a saved report.")
    show.add_argument("report_id", type=int)
    show.add_argument("--json", action="store_true", help="Print full JSON.")
    compare = history_sub.add_parser("compare", help="Compare two saved reports.")
    compare.add_argument("before_id", type=int)
    compare.add_argument("after_id", type=int)
    compare.add_argument("--json", action="store_true", help="Print full JSON diff.")

    timeline = subparsers.add_parser(
        "timeline", help="Show the unified event timeline for an engagement."
    )
    timeline.add_argument("--engagement-id", required=True)
    timeline.add_argument("--limit", type=int, default=200)

    findings = subparsers.add_parser(
        "findings", help="Review and update engagement finding lifecycle."
    )
    finding_sub = findings.add_subparsers(dest="finding_action")
    finding_list = finding_sub.add_parser("list", help="List engagement findings.")
    finding_list.add_argument("--engagement-id", required=True)
    finding_status = finding_sub.add_parser(
        "set-status", help="Update a finding lifecycle state."
    )
    finding_status.add_argument("finding_id")
    finding_status.add_argument(
        "status",
        choices=("new", "confirmed", "false_positive", "accepted", "fixed"),
    )
    finding_status.add_argument("--engagement-id", required=True)
    finding_status.add_argument("--actor", default="operator")
    finding_status.add_argument("--note")
    finding_events = finding_sub.add_parser(
        "events", help="List lifecycle events for a finding."
    )
    finding_events.add_argument("finding_id")
    finding_events.add_argument("--engagement-id", required=True)

    recommendations = subparsers.add_parser(
        "recommendations",
        help="Manage persisted follow-up recommendation states.",
    )
    recommendation_sub = recommendations.add_subparsers(dest="recommendation_action")
    set_status = recommendation_sub.add_parser(
        "set-status",
        help="Update the status of a recommendation saved in report history.",
    )
    recommendation_list = recommendation_sub.add_parser(
        "list", help="List deduplicated recommendations in one engagement."
    )
    recommendation_list.add_argument("--engagement-id", required=True)
    set_status.add_argument("recommendation_id")
    set_status.add_argument(
        "status",
        choices=("suggested", "executed", "inconclusive", "completed"),
    )
    set_status.add_argument(
        "--engagement-id",
        help="Update the status only within this engagement.",
    )

    operations = subparsers.add_parser(
        "operations", help="Inspect and plan deterministic Core operations."
    )
    operation_sub = operations.add_subparsers(dest="operation_action")
    operation_list = operation_sub.add_parser(
        "list", help="List selectable Core operations and prerequisites."
    )
    operation_list.add_argument("--domain")
    operation_list.add_argument(
        "--stage",
        choices=(
            "engagement_setup", "external_reconnaissance", "vulnerability_research",
            "poc_engineering", "initial_access", "internal_reconnaissance",
            "privilege_escalation_research", "persistence_research",
            "post_exploitation_research", "lateral_movement_pivot_research",
            "cleanup_recovery", "reporting",
        ),
        help="Limit results to operations registered for one lifecycle stage.",
    )
    operation_list.add_argument("--json", action="store_true", help="Print JSON.")
    operation_discover = operation_sub.add_parser(
        "discover", help=(
            "Discover Core operations for an arbitrary starting asset or evidence type."
        )
    )
    operation_discover.add_argument("--engagement-id")
    operation_discover.add_argument("--entry-point-type", required=True)
    operation_discover.add_argument(
        "--assessment-profile",
        choices=("black_box", "gray_box", "white_box", "hybrid"),
        default="black_box",
    )
    operation_discover.add_argument("--json", action="store_true", help="Print JSON.")
    operation_plan = operation_sub.add_parser(
        "plan", help="Evaluate one selected operation from an explicit entry point."
    )
    operation_plan.add_argument("--engagement-id")
    operation_plan.add_argument("--operation-id", required=True)
    operation_plan.add_argument("--entry-point")
    operation_plan.add_argument("--inputs-json", default="{}")
    operation_plan.add_argument("--evidence-json", default="[]")
    operation_plan.add_argument("--evidence-sources-json", default="[]")
    operation_plan.add_argument("--source-task-id")
    operation_plan.add_argument("--source-attempt", type=int)
    operation_plan.add_argument("--candidate-key")
    operation_refresh = operation_sub.add_parser(
        "refresh", help="Re-evaluate every operation against current verified campaign evidence."
    )
    operation_refresh.add_argument("--engagement-id", required=True)
    operation_refresh.add_argument("--inputs-by-operation-json", default="{}")
    operation_refresh.add_argument("--evidence-json", default="[]")
    operation_refresh.add_argument("--evidence-sources-json", default="[]")
    operation_refresh.add_argument("--json", action="store_true", help="Print JSON.")
    operation_history = operation_sub.add_parser(
        "history", help="List persisted Core operation plan history."
    )
    operation_history.add_argument("--engagement-id", required=True)
    operation_history.add_argument("--operation-id")
    operation_history.add_argument("--limit", type=int, default=100)
    operation_handoff = operation_sub.add_parser(
        "handoff", help="Create a Task from a saved Core plan without dispatching it."
    )
    operation_handoff.add_argument("--engagement-id", required=True)
    operation_handoff.add_argument("--plan-id", required=True)
    operation_handoff.add_argument("--target", required=True)
    operation_handoff.add_argument("--tool-id", required=True)
    operation_handoff.add_argument("--idempotency-key", required=True)
    operation_handoff.add_argument("--created-by", required=True)
    operation_handoff.add_argument("--approval-required", action="store_true")
    operation_handoff.add_argument("--third-party", choices=("true", "false"))
    operation_handoffs = operation_sub.add_parser(
        "handoffs", help="List durable Core plan-to-Task handoffs and current Task states."
    )
    operation_handoffs.add_argument("--engagement-id", required=True)
    operation_handoffs.add_argument("--plan-id")
    operation_handoffs.add_argument("--limit", type=int, default=100)
    operation_handoffs.add_argument(
        "--page-info",
        action="store_true",
        help="Return a handoff page with has_more and a continuation cursor.",
    )
    operation_handoffs.add_argument(
        "--before-created-at",
        help="Continue after the last page timestamp (ISO 8601 with timezone).",
    )
    operation_handoffs.add_argument(
        "--before-handoff-id",
        help="Handoff ID paired with --before-created-at as a stable cursor.",
    )
    operation_results = operation_sub.add_parser(
        "task-results", help="Show Task results and artifact integrity for one Core plan."
    )
    operation_results.add_argument("--engagement-id", required=True)
    operation_results.add_argument("--plan-id", required=True)
    operation_review = operation_sub.add_parser(
        "review-artifact", help="Accept or reject one Core Task artifact as evidence."
    )
    operation_review.add_argument("--engagement-id", required=True)
    operation_review.add_argument("--plan-id", required=True)
    operation_review.add_argument("--artifact-id", required=True)
    operation_review.add_argument("--decision", choices=("accepted", "rejected"), required=True)
    operation_review.add_argument("--evidence-category")
    operation_review.add_argument("--actor", required=True)
    operation_review.add_argument("--rationale", required=True)
    operation_reviews = operation_sub.add_parser(
        "reviews", help="Show append-only artifact review history for one Core plan."
    )
    operation_reviews.add_argument("--engagement-id", required=True)
    operation_reviews.add_argument("--plan-id", required=True)

    discovery = subparsers.add_parser(
        "discovery",
        help="Inspect asset classification, workflow candidates, and coverage gaps.",
    )
    discovery_sub = discovery.add_subparsers(dest="discovery_action")
    discovery_show = discovery_sub.add_parser(
        "show",
        help="Build a read-only discovery snapshot from the current Engagement inventory.",
    )
    discovery_show.add_argument(
        "--engagement-id",
        help="Use this Engagement; defaults to the active Shell/TUI workspace.",
    )
    discovery_show.add_argument("--json", action="store_true", help="Print JSON.")
    discovery_refresh = discovery_sub.add_parser(
        "refresh",
        help="Rebuild and persist an immutable snapshot from current verified campaign evidence.",
    )
    discovery_refresh.add_argument("--engagement-id")
    discovery_refresh.add_argument("--json", action="store_true", help="Print JSON.")
    discovery_history = discovery_sub.add_parser(
        "history", help="List persisted Discovery snapshot revisions."
    )
    discovery_history.add_argument("--engagement-id")
    discovery_history.add_argument("--limit", type=int, default=20)
    discovery_history.add_argument("--json", action="store_true", help="Print JSON.")
    discovery_diff = discovery_sub.add_parser(
        "diff", help="Compare two immutable Discovery snapshot revisions."
    )
    discovery_diff.add_argument("--engagement-id")
    discovery_diff.add_argument("--from-revision", type=int, required=True)
    discovery_diff.add_argument("--to-revision", type=int, required=True)
    discovery_diff.add_argument("--json", action="store_true", help="Print JSON.")

    recon = subparsers.add_parser(
        "recon", help="Queue a scoped external reconnaissance workflow."
    )
    recon_sub = recon.add_subparsers(dest="recon_action")
    recon_start = recon_sub.add_parser(
        "start", help="Queue passive DNS discovery and optional HTTP service discovery."
    )
    recon_start.add_argument("--engagement-id", required=True)
    recon_start.add_argument("--domain", required=True, help="One root DNS domain.")
    recon_start.add_argument(
        "--include-httpx", action="store_true",
        help="Also queue a low-impact HTTPS probe for https://DOMAIN.",
    )
    recon_start.add_argument(
        "--third-party", choices=("yes", "no", "unknown"), default="unknown"
    )
    recon_start.add_argument("--actor", default=getpass.getuser())
    recon_start.add_argument(
        "--run-id", help="Stable identifier for safe retries; generated when omitted."
    )

    tools = subparsers.add_parser("tools", help="Inspect declared tool capabilities.")
    tool_sub = tools.add_subparsers(dest="tools_action")
    tool_list = tool_sub.add_parser("list", help="List tools known to APTT Core.")
    tool_list.add_argument("--domain")
    tool_list.add_argument("--action")
    tool_list.add_argument("--platform")
    tool_list.add_argument("--import-format")
    tool_list.add_argument("--json", action="store_true", help="Print JSON.")
    tool_status = tool_sub.add_parser(
        "status", help="Probe installed versions of implemented adapters."
    )
    tool_status.add_argument("--json", action="store_true", help="Print JSON.")
    tool_options = tool_sub.add_parser(
        "options", help="Inspect documented native options for a tool."
    )
    tool_options.add_argument("tool_id", nargs="?")
    tool_options.add_argument("--json", action="store_true", help="Print JSON.")
    tool_presets = tool_sub.add_parser(
        "presets", help="List and manage named, reusable tool option presets."
    )
    preset_sub = tool_presets.add_subparsers(dest="tool_presets_action")
    preset_list = preset_sub.add_parser("list", help="List saved named presets.")
    preset_list.add_argument("tool_id", nargs="?")
    preset_list.add_argument("--json", action="store_true", help="Print JSON.")
    preset_save = preset_sub.add_parser(
        "save", help="Save current or supplied options as a named preset."
    )
    preset_save.add_argument("tool_id")
    preset_save.add_argument("name")
    preset_save.add_argument(
        "--options-json",
        help="Preset options as a JSON object; defaults to current tool profile.",
    )
    preset_use = preset_sub.add_parser(
        "use", help="Activate a named preset as the tool's current profile."
    )
    preset_use.add_argument("tool_id")
    preset_use.add_argument("name")
    preset_use.add_argument("--json", action="store_true", help="Print JSON.")
    preset_delete = preset_sub.add_parser("delete", help="Delete a named preset.")
    preset_delete.add_argument("tool_id")
    preset_delete.add_argument("name")
    preset_delete.add_argument("--json", action="store_true", help="Print JSON.")
    tool_configure = tool_sub.add_parser(
        "configure", help="Edit and save a validated per-tool option profile."
    )
    tool_configure.add_argument("tool_id")
    tool_configure.add_argument(
        "--options-json", help="Replace the profile from a JSON object (for scripting)."
    )
    tool_configure.add_argument("--json", action="store_true", help="Print JSON.")
    tool_preview = tool_sub.add_parser(
        "preview", help="Validate options and preview the exact argv without execution."
    )
    tool_preview.add_argument("tool_id", choices=("nmap",))
    tool_preview.add_argument("--target", required=True)
    tool_preview.add_argument(
        "--profile",
        choices=(
            "quick_tcp", "top_tcp", "syn_tcp", "full_tcp", "os_detection",
            "nse", "top_udp", "common_udp", "tcp_udp",
        ),
        default="quick_tcp",
    )
    tool_preview.add_argument("--ports")
    tool_preview.add_argument(
        "--timing",
        choices=("T0", "T1", "T2", "T3", "T4", "T5"),
        default=None,
    )
    tool_preview.add_argument("--retries")
    tool_preview.add_argument("--scripts")
    tool_preview.add_argument("--host-timeout")
    tool_preview.add_argument("--scan-delay")
    tool_preview.add_argument("--max-rate", type=int)
    tool_preview.add_argument("--source-port", type=int)
    tool_preview.add_argument(
        "--additional-args",
        help="Additional Nmap argv tokens encoded as a JSON string array.",
    )
    tool_preview.add_argument(
        "--arp-discovery", action=argparse.BooleanOptionalAction, default=None
    )
    tool_preview.add_argument(
        "--service-version", action=argparse.BooleanOptionalAction, default=None
    )
    tool_preview.add_argument(
        "--default-scripts", action=argparse.BooleanOptionalAction, default=None
    )
    tool_preview.add_argument(
        "--os-detection", action=argparse.BooleanOptionalAction, default=None
    )
    tool_preview.add_argument("--json", action="store_true", help="Print JSON.")

    campaign = subparsers.add_parser(
        "campaign",
        help="Create, list, or resume a human-readable assessment campaign.",
    )
    campaign_sub = campaign.add_subparsers(dest="campaign_action")
    campaign_start = campaign_sub.add_parser(
        "start", help="Guided campaign setup with safe defaults and saved context."
    )
    campaign_start.add_argument(
        "--json", action="store_true", help="Print the created campaign as JSON."
    )
    campaign_open = campaign_sub.add_parser(
        "open", help="Resume an active campaign by name or interactive selection."
    )
    campaign_open.add_argument("name", nargs="?")
    campaign_open.add_argument("--json", action="store_true")
    campaign_list = campaign_sub.add_parser(
        "list", help="List campaigns across active Projects."
    )
    campaign_list.add_argument("--json", action="store_true")

    context = subparsers.add_parser(
        "context", help="Show, select, or clear the active local workspace context."
    )
    context_sub = context.add_subparsers(dest="context_action")
    context_sub.add_parser("show", help="Show the active Project and Engagement.")
    context_use = context_sub.add_parser(
        "use", help="Select an active Project and optional Engagement."
    )
    context_use.add_argument("--project-id", required=True)
    context_use.add_argument("--engagement-id")
    context_sub.add_parser("clear", help="Clear the active local workspace context.")

    stages = subparsers.add_parser(
        "stages", help="Enter any lifecycle stage without manually creating a campaign."
    )
    stages_sub = stages.add_subparsers(dest="stage_action")
    stages_list = stages_sub.add_parser("list", help="List all twelve lifecycle stages.")
    stages_list.add_argument("--json", action="store_true")
    stages_open = stages_sub.add_parser(
        "open", help="Open a standalone stage and prepare its internal assessment context."
    )
    stages_open.add_argument(
        "stage_id",
        choices=(
            "engagement_setup", "external_reconnaissance", "vulnerability_research",
            "poc_engineering", "initial_access", "internal_reconnaissance",
            "privilege_escalation_research", "persistence_research",
            "post_exploitation_research", "lateral_movement_pivot_research",
            "cleanup_recovery", "reporting",
        ),
    )
    stages_open.add_argument("--json", action="store_true")
    stage_id_choices = (
        "engagement_setup", "external_reconnaissance", "vulnerability_research",
        "poc_engineering", "initial_access", "internal_reconnaissance",
        "privilege_escalation_research", "persistence_research",
        "post_exploitation_research", "lateral_movement_pivot_research",
        "cleanup_recovery", "reporting",
    )
    stages_progress = stages_sub.add_parser(
        "progress", help="Show persisted progress for all campaign stages."
    )
    stages_progress.add_argument("--engagement-id")
    stages_progress.add_argument("--json", action="store_true")
    stages_history = stages_sub.add_parser(
        "history", help="Show immutable stage transition history."
    )
    stages_history.add_argument("stage_id", nargs="?", choices=stage_id_choices)
    stages_history.add_argument("--engagement-id")
    stages_history.add_argument("--json", action="store_true")
    for stage_action in ("start", "complete", "skip"):
        action_parser = stages_sub.add_parser(
            stage_action, help=f"Explicitly {stage_action} a campaign stage."
        )
        action_parser.add_argument("stage_id", choices=stage_id_choices)
        action_parser.add_argument("--engagement-id")
        action_parser.add_argument("--actor", default="operator")
        action_parser.add_argument("--reason", default="")
        action_parser.add_argument("--json", action="store_true")

    projects = subparsers.add_parser("projects", help="Manage project workspaces.")
    project_sub = projects.add_subparsers(dest="project_action")
    project_create = project_sub.add_parser("create", help="Create a project.")
    project_create.add_argument("--name", required=True)
    project_create.add_argument("--description")
    project_sub.add_parser("list", help="List projects.")
    project_show = project_sub.add_parser("show", help="Show a project.")
    project_show.add_argument("project_id")
    project_status = project_sub.add_parser(
        "set-status", help="Archive a project after its engagements are closed."
    )
    project_status.add_argument("project_id")
    project_status.add_argument("status", choices=("active", "archived"))

    engagements = subparsers.add_parser("engagements", help="Manage assessment engagements.")
    engagement_sub = engagements.add_subparsers(dest="engagement_action")
    engagement_report = engagement_sub.add_parser(
        "report", help="Build a read-only evidence-linked report for an engagement."
    )
    engagement_report.add_argument("--engagement-id", required=True)
    engagement_report.add_argument("--graph-limit", type=int, default=1000)
    engagement_create = engagement_sub.add_parser("create", help="Create an engagement.")
    engagement_create.add_argument("--project-id", required=True)
    engagement_create.add_argument("--name", required=True)
    engagement_create.add_argument("--objective", default="")
    engagement_create.add_argument(
        "--profile", choices=("black_box", "gray_box", "white_box", "hybrid"),
        default="black_box",
    )
    engagement_create.add_argument(
        "--mode", choices=("manual", "assisted", "automated"), default="manual"
    )
    engagement_create.add_argument(
        "--scope-mode", choices=("scoped", "unscoped"), default="scoped",
        help="Target boundary mode; unscoped disables Scope target allowlist matching.",
    )
    engagement_create.add_argument(
        "--impact-profile", choices=("passive", "low_impact", "active", "intrusive"),
        default="passive", help="Execution-impact profile, independent of automation mode.",
    )
    engagement_create.add_argument(
        "--lifecycle-entry-point",
        choices=("campaign_planning", "external_reconnaissance", "enumeration",
                 "vulnerability_assessment", "vulnerability_research", "exploit_research",
                 "exploit_poc", "initial_access", "internal_reconnaissance",
                 "privilege_escalation", "persistence_assessment", "lateral_movement",
                 "post_exploitation", "cleanup_recovery", "reporting"),
        default="external_reconnaissance",
        help="Campaign starting phase, independent of operation-specific input entry points.",
    )
    engagement_create.add_argument(
        "--stealth-strategy-json", default="{}",
        help="Campaign visibility/detection strategy as a JSON object.",
    )
    engagement_create.add_argument(
        "--scope-json",
        help="Optional JSON object describing declared scope inclusions/exclusions.",
    )
    engagement_strategy = engagement_sub.add_parser(
        "set-stealth-strategy", help="Version and update an engagement campaign strategy."
    )
    engagement_strategy.add_argument("engagement_id")
    engagement_strategy.add_argument("--expected-version", type=int, required=True)
    engagement_strategy.add_argument("--strategy-json", required=True)
    engagement_strategy.add_argument("--actor", default="operator")
    engagement_strategy.add_argument("--reason", required=True)
    engagement_history = engagement_sub.add_parser(
        "stealth-history", help="Show immutable campaign strategy history."
    )
    engagement_history.add_argument("engagement_id")
    engagement_list = engagement_sub.add_parser("list", help="List engagements.")
    engagement_list.add_argument("--project-id")
    engagement_show = engagement_sub.add_parser("show", help="Show an engagement.")
    engagement_show.add_argument("engagement_id")
    engagement_status = engagement_sub.add_parser(
        "set-status", help="Close, archive, or reopen an engagement."
    )
    engagement_status.add_argument("engagement_id")
    engagement_status.add_argument(
        "status", choices=("active", "closed", "archived")
    )

    assets = subparsers.add_parser(
        "assets", help="Manage project assets and engagement observations."
    )
    asset_sub = assets.add_subparsers(dest="asset_action")
    asset_add = asset_sub.add_parser("add", help="Add an asset observation to an engagement.")
    asset_add.add_argument("--engagement-id", required=True)
    asset_add.add_argument(
        "--type",
        dest="asset_type",
        required=True,
        choices=(
            "ip_address", "hostname", "domain", "network", "url",
            "application", "cloud_resource", "device", "software_component",
            "host", "container_instance", "container_image", "oci_image", "sbom_document",
            "k8s_cluster", "k8s_node", "k8s_namespace", "k8s_workload", "k8s_pod", "k8s_service",
        ),
    )
    asset_add.add_argument("--value", required=True)
    asset_add.add_argument("--display-name")
    asset_add.add_argument("--source", default="manual")
    asset_add.add_argument("--source-ref")
    asset_add.add_argument(
        "--confidence", choices=("high", "medium", "low", "unverified"), default="medium"
    )
    asset_add.add_argument("--details-json", default="{}")
    asset_add.add_argument("--observed-at")
    asset_add.add_argument("--created-by", default="operator")
    asset_import_docker = asset_sub.add_parser(
        "import-docker", help="Import Docker Engine inspect JSON into an engagement."
    )
    asset_import_docker.add_argument("--engagement-id", required=True)
    asset_import_docker.add_argument("input", nargs="?", default="-")
    asset_import_docker.add_argument("--source-name")
    asset_import_docker.add_argument("--created-by", default="operator")
    asset_import_docker_images = asset_sub.add_parser(
        "import-docker-images", help="Import Docker image inspect JSON into an engagement."
    )
    asset_import_docker_images.add_argument("--engagement-id", required=True)
    asset_import_docker_images.add_argument("input", nargs="?", default="-")
    asset_import_docker_images.add_argument("--source-name")
    asset_import_docker_images.add_argument("--created-by", default="operator")
    asset_import_kubernetes = asset_sub.add_parser(
        "import-kubernetes", help="Import kubectl/API JSON inventory into an engagement."
    )
    asset_import_kubernetes.add_argument("--engagement-id", required=True)
    asset_import_kubernetes.add_argument("--cluster-id", required=True)
    asset_import_kubernetes.add_argument("--cluster-name")
    asset_import_kubernetes.add_argument("input", nargs="?", default="-")
    asset_import_kubernetes.add_argument("--source-name")
    asset_import_kubernetes.add_argument("--created-by", default="operator")
    asset_diff_kubernetes = asset_sub.add_parser(
        "diff-kubernetes-templates",
        help="Compare normalized workload Pod templates from two Kubernetes snapshots.",
    )
    asset_diff_kubernetes.add_argument("--cluster-id", required=True)
    asset_diff_kubernetes.add_argument("previous")
    asset_diff_kubernetes.add_argument("current")
    asset_diff_kubernetes.add_argument(
        "--previous-captured-at",
        help="Timezone-aware ISO-8601 capture time for the previous snapshot.",
    )
    asset_diff_kubernetes.add_argument(
        "--current-captured-at",
        help="Timezone-aware ISO-8601 capture time for the current snapshot.",
    )
    asset_diff_kubernetes.add_argument(
        "--audit-events",
        help="Optional Kubernetes audit Event/EventList JSON for event correlation.",
    )
    asset_analyze_kubernetes = asset_sub.add_parser(
        "analyze-kubernetes",
        help="Combine two Kubernetes snapshots, RBAC analysis and Audit Events.",
    )
    asset_analyze_kubernetes.add_argument("--cluster-id", required=True)
    asset_analyze_kubernetes.add_argument("--previous-captured-at", required=True)
    asset_analyze_kubernetes.add_argument("--current-captured-at", required=True)
    asset_analyze_kubernetes.add_argument("--audit-events", required=True)
    asset_analyze_kubernetes.add_argument("--engagement-id")
    asset_analyze_kubernetes.add_argument("--created-by", default="operator")
    asset_analyze_kubernetes.add_argument("previous")
    asset_analyze_kubernetes.add_argument("current")
    asset_k8s_history = asset_sub.add_parser(
        "list-kubernetes-analyses",
        help="List persisted Kubernetes assessment history for an engagement.",
    )
    asset_k8s_history.add_argument("--engagement-id", required=True)
    asset_k8s_history.add_argument("--cluster-id")
    asset_k8s_history.add_argument("--limit", type=int, default=100)
    asset_k8s_show = asset_sub.add_parser(
        "show-kubernetes-analysis",
        help="Retrieve one persisted Kubernetes assessment result.",
    )
    asset_k8s_show.add_argument("--engagement-id", required=True)
    asset_k8s_show.add_argument("analysis_id")
    asset_list = asset_sub.add_parser("list", help="List assets linked to an engagement.")
    asset_list.add_argument("--engagement-id", required=True)
    asset_show = asset_sub.add_parser("show", help="Show an asset in an engagement context.")
    asset_show.add_argument("asset_id")
    asset_show.add_argument("--engagement-id", required=True)
    asset_observations = asset_sub.add_parser(
        "observations", help="List provenance observations for an asset."
    )
    asset_observations.add_argument("asset_id")
    asset_observations.add_argument("--engagement-id", required=True)
    asset_relationship_add = asset_sub.add_parser(
        "link", help="Link two engagement assets with explicit evidence."
    )
    asset_relationship_add.add_argument("--engagement-id", required=True)
    asset_relationship_add.add_argument("--source-asset-id", required=True)
    asset_relationship_add.add_argument("--target-asset-id", required=True)
    asset_relationship_add.add_argument(
        "--type", dest="relationship_type",
        choices=(
            "contains_component", "runs_component", "serves_application",
            "hosts_service", "depends_on", "runs_image", "runs_on_host",
            "has_manifest", "describes_image", "contains_node", "contains_namespace",
            "contains_resource", "owns_workload", "manages_pod", "schedules_pod",
            "selects_pod", "routes_to_pod",
        ),
        required=True,
    )
    asset_relationship_add.add_argument("--source", required=True)
    asset_relationship_add.add_argument("--source-ref", required=True)
    asset_relationship_add.add_argument(
        "--confidence", choices=("high", "medium", "low", "unverified"),
        default="medium",
    )
    asset_relationship_add.add_argument("--evidence-json", default="{}")
    asset_relationship_add.add_argument("--observed-at")
    asset_relationship_add.add_argument("--created-by", default="operator")
    asset_relationship_list = asset_sub.add_parser(
        "links", help="List evidence-backed relationships in an engagement."
    )
    asset_relationship_list.add_argument("--engagement-id", required=True)
    asset_relationship_list.add_argument("--asset-id")

    tasks = subparsers.add_parser("tasks", help="Create and manage persistent assessment tasks.")
    task_sub = tasks.add_subparsers(dest="task_action")
    task_create = task_sub.add_parser("create", help="Create an idempotent task.")
    task_create.add_argument("--engagement-id", required=True)
    task_create.add_argument("--type", dest="task_type", required=True)
    task_create.add_argument("--target", required=True)
    task_create.add_argument(
        "--action", choices=[item.value for item in ScopeAction], required=True
    )
    task_create.add_argument("--tool-id", required=True)
    task_create.add_argument("--idempotency-key", required=True)
    task_create.add_argument("--created-by", default=getpass.getuser())
    task_create.add_argument("--input-json", default="{}", help="Task input object as JSON.")
    task_create.add_argument(
        "--approval-required",
        action="store_true",
        help="Require an additional approval beyond the operating-mode workflow.",
    )
    task_create.add_argument("--third-party", choices=("yes", "no", "unknown"), default="unknown")
    task_dependencies = task_sub.add_parser(
        "dependencies", help="Inspect or attach Task prerequisites."
    )
    task_dependencies.add_argument("task_id")
    task_dependencies.add_argument(
        "--depends-on", action="append", dest="depends_on_task_ids",
        help="Prerequisite Task ID; repeat to attach multiple prerequisites."
    )
    task_dependencies.add_argument("--actor", default=getpass.getuser())
    task_graph = task_sub.add_parser(
        "graph", help="Show the Engagement task dependency graph and readiness."
    )
    task_graph.add_argument("--engagement-id", required=True)
    task_queue = task_sub.add_parser(
        "queue", help="Show exact task queue depth and Worker lease health."
    )
    task_queue.add_argument("--engagement-id", required=True)
    task_list = task_sub.add_parser("list", help="List tasks for an engagement.")
    task_list.add_argument("--engagement-id", required=True)
    task_list.add_argument("--status", choices=[item.value for item in TaskStatus])
    task_show = task_sub.add_parser("show", help="Show one task.")
    task_show.add_argument("task_id")
    task_transition = task_sub.add_parser("transition", help="Apply a task lifecycle action.")
    task_transition.add_argument("task_id")
    task_transition.add_argument(
        "--action", choices=[item.value for item in TaskAction], required=True
    )
    task_transition.add_argument("--actor", default=getpass.getuser())
    task_transition.add_argument("--result-json")
    task_transition.add_argument("--error")
    task_transition.add_argument(
        "--acknowledge-uncertain",
        action="store_true",
        help="Acknowledge that the previous attempt may already have caused external effects.",
    )
    task_transition.add_argument(
        "--retry-reason", help="Operator reason required when retrying a failed or blocked Task."
    )
    task_attempts = task_sub.add_parser(
        "attempts", help="Show execution attempts, outcomes and attempt-scoped artifacts."
    )
    task_attempts.add_argument("task_id")
    task_events = task_sub.add_parser("events", help="Show immutable task event history.")
    task_events.add_argument("task_id")
    task_artifacts = task_sub.add_parser(
        "artifacts", help="List immutable artifacts produced by a task."
    )
    task_artifacts.add_argument("task_id")
    task_artifacts.add_argument(
        "--download", dest="artifact_id", help="Download one artifact by ID."
    )
    task_artifacts.add_argument("--output", help="Destination path for --download.")
    task_artifacts.add_argument(
        "--overwrite", action="store_true", help="Allow replacing an existing output file."
    )

    paths = subparsers.add_parser(
        "paths", help="Declare and evaluate immutable Attack Path Claims."
    )
    path_sub = paths.add_subparsers(dest="path_action")
    path_create = path_sub.add_parser("create", help="Create an ordered path claim.")
    path_create.add_argument("--engagement-id", required=True)
    path_create.add_argument("--source-asset-id", required=True)
    path_create.add_argument("--terminal-asset-id", required=True)
    path_create.add_argument(
        "--relationship-id", action="append", required=True,
        help="Relationship ID in path order; repeat once per transition.",
    )
    path_create.add_argument("--impact-objective", required=True)
    path_create.add_argument("--created-by", default=getpass.getuser())
    path_list = path_sub.add_parser("list", help="List path claims in an engagement.")
    path_list.add_argument("--engagement-id", required=True)
    path_show = path_sub.add_parser("show", help="Show one immutable path claim.")
    path_show.add_argument("--engagement-id", required=True)
    path_show.add_argument("claim_id")
    path_evaluate = path_sub.add_parser(
        "evaluate", help="Evaluate every transition and the terminal impact."
    )
    path_evaluate.add_argument("--engagement-id", required=True)
    path_evaluate.add_argument("claim_id")

    graph = subparsers.add_parser(
        "graph", help="Inspect the evidence-derived Attack Graph for an engagement."
    )
    graph_sub = graph.add_subparsers(dest="graph_action")
    graph_show = graph_sub.add_parser(
        "show", help="Show nodes, relationships, path evaluations and Evidence Records."
    )
    graph_show.add_argument("--engagement-id", required=True)
    graph_show.add_argument("--limit", type=int, default=500)

    evidence = subparsers.add_parser(
        "evidence", help="Append and inspect immutable engagement Evidence Records."
    )
    evidence_sub = evidence.add_subparsers(dest="evidence_action")
    evidence_add = evidence_sub.add_parser("add", help="Append an evidence record.")
    evidence_add.add_argument("--engagement-id", required=True)
    evidence_add.add_argument(
        "--subject-kind", choices=("asset", "relationship", "finding", "path_claim"),
        required=True,
    )
    evidence_add.add_argument("--subject-id", required=True)
    evidence_add.add_argument(
        "--kind", dest="evidence_kind",
        choices=("observation", "validation", "contradiction", "review"),
        required=True,
    )
    evidence_add.add_argument(
        "--outcome",
        choices=("observed", "validated", "contradicted", "inconclusive"),
        required=True,
    )
    evidence_add.add_argument("--source", required=True)
    evidence_add.add_argument("--actor", default=getpass.getuser())
    evidence_add.add_argument("--source-version")
    evidence_add.add_argument("--task-id")
    evidence_add.add_argument("--source-ref")
    evidence_add.add_argument("--artifact-id")
    evidence_add.add_argument("--artifact-sha256")
    evidence_add.add_argument("--observed-at")
    evidence_add.add_argument("--context-json", default="{}")
    evidence_add.add_argument("--supersedes-id")
    evidence_list = evidence_sub.add_parser(
        "list", help="List evidence history for an engagement or exact subject."
    )
    evidence_list.add_argument("--engagement-id", required=True)
    evidence_list.add_argument(
        "--subject-kind", choices=("asset", "relationship", "finding", "path_claim")
    )
    evidence_list.add_argument("--subject-id")
    evidence_list.add_argument("--limit", type=int, default=500)

    scope = subparsers.add_parser(
        "scope", help="Manage persisted engagement scope policies and decisions."
    )
    scope_sub = scope.add_subparsers(dest="scope_action")
    scope_set = scope_sub.add_parser("set", help="Append a new scope policy version.")
    scope_set.add_argument("--engagement-id", required=True)
    scope_set.add_argument("--policy-json", required=True, help="Path to a scope policy JSON file.")
    scope_set.add_argument("--created-by", default=getpass.getuser())
    scope_set.add_argument("--reason", required=True, help="Reason for this policy version.")
    scope_show = scope_sub.add_parser("show", help="Show the current scope policy.")
    scope_show.add_argument("--engagement-id", required=True)
    scope_history = scope_sub.add_parser("history", help="Show immutable scope policy history.")
    scope_history.add_argument("--engagement-id", required=True)
    scope_evaluate = scope_sub.add_parser(
        "evaluate", help="Evaluate and persist one target/action scope decision."
    )
    scope_evaluate.add_argument("--engagement-id", required=True)
    scope_evaluate.add_argument("--target", required=True)
    scope_evaluate.add_argument(
        "--action", choices=[item.value for item in ScopeAction], required=True
    )
    scope_evaluate.add_argument("--port", type=int)
    scope_evaluate.add_argument(
        "--protocol", choices=("tcp", "udp", "sctp", "icmp", "http", "https")
    )
    scope_evaluate.add_argument(
        "--third-party", choices=("yes", "no", "unknown"), default="unknown"
    )
    scope_evaluate.add_argument("--task-id")
    scope_evaluate.add_argument("--created-by", default=getpass.getuser())
    scope_decisions = scope_sub.add_parser(
        "decisions", help="List persisted scope decisions."
    )
    scope_decisions.add_argument("--engagement-id", required=True)
    scope_decisions.add_argument("--task-id")
    scope_decisions.add_argument("--limit", type=int, default=100)

    worker = subparsers.add_parser(
        "worker", help="Run the PostgreSQL-backed background task worker."
    )
    worker.add_argument(
        "--worker-id",
        default=os.environ.get("APTT_WORKER_ID")
        or f"{getpass.getuser()}-{socket.gethostname()}-{os.getpid()}",
    )
    worker.add_argument("--poll-interval", type=float, default=1.0)
    worker.add_argument("--lease-seconds", type=int, default=60)
    worker.add_argument("--concurrency", type=int, default=1)
    worker.add_argument("--engagement-id", help="Restrict one-shot execution to an engagement.")
    worker.add_argument("--once", action="store_true", help="Claim and execute at most one task.")

    serve = subparsers.add_parser("serve", help="Start the local HTTP API.")
    serve.add_argument("--host", default=settings.host)
    serve.add_argument("--port", type=int, default=settings.port)
    serve.add_argument("--log-level", default=settings.log_level)
    return parser


def _render_text(report: ResearchReport) -> str:
    lines = [
        f"APTT report | parser: {report.parser} | services: {len(report.services)} "
        f"| findings: {len(report.findings)} "
        f"| components: {len(report.components)}",
        "",
    ]
    if report.components:
        component_research_by_identity = {
            item.component.model_dump_json(): item
            for item in report.component_research
        }
        lines.append("")
        lines.append(f"Software components ({len(report.components)}):")
        for component in report.components:
            identity = component.purl or component.spdx_id or component.bom_ref or component.name
            version = f"@{component.version}" if component.version else ""
            lines.append(f"[COMPONENT] {component.name}{version} — {identity}")
            if component.cpe:
                lines.append("    CPE: " + ", ".join(component.cpe))
            if component.dependencies:
                lines.append("    Dependencies: " + ", ".join(component.dependencies))
            research = component_research_by_identity.get(
                component.model_dump_json()
            )
            if research is not None:
                lines.append("    NVD CPE lookup: " + research.lookup_status)
                lines.append("    OSV package lookup: " + research.osv_lookup_status)
                for candidate in research.candidates:
                    lines.append(
                        "    [CVE] " + candidate.cve_id
                        + " | applicability: " + candidate.affected
                        + " | confidence: " + candidate.confidence
                    )
                for advisory in research.advisories:
                    aliases = (
                        " | aliases: " + ", ".join(advisory.aliases)
                        if advisory.aliases else ""
                    )
                    lines.append(
                        "    [OSV] " + advisory.advisory_id
                        + aliases
                        + " | " + (advisory.summary or "No summary")
                    )
                for note in research.notes:
                    lines.append("    Note: " + note)
    if report.source_name:
        lines.append(f"Source: {report.source_name}")
    if report.source_sha256:
        lines.append(f"Input SHA-256: {report.source_sha256}")
    if report.source_name or report.source_sha256:
        lines.append("")
    for host in report.hosts:
        identity = host.hostname or host.address
        lines.append(f"[HOST] {identity} ({host.status})")
        if host.latency_ms is not None:
            lines.append(f"    Latency: {host.latency_ms:.3f} ms")
        if host.mac_address:
            vendor = f" ({host.mac_vendor})" if host.mac_vendor else ""
            lines.append(f"    MAC: {host.mac_address}{vendor}")
        for os_match in host.os_matches:
            lines.append(f"    OS: {os_match}")
        if host.uptime:
            lines.append(f"    Uptime: {host.uptime}")
        if host.network_distance:
            lines.append(f"    Network distance: {host.network_distance}")
        if host.service_info:
            lines.append(f"    Service info: {host.service_info}")
    for item in report.services:
        fingerprint = item.fingerprint
        endpoint = f"{fingerprint.host}:{fingerprint.port}/{fingerprint.protocol}"
        identity = " ".join(
            part for part in (fingerprint.product, fingerprint.version) if part
        ) or fingerprint.service or "unknown service"
        lines.append(f"[+] {endpoint} [{fingerprint.state}] — {identity}")
        if fingerprint.extra_info:
            lines.append(f"    Extra: {fingerprint.extra_info}")
        if fingerprint.cpe:
            lines.append(f"    CPE: {', '.join(fingerprint.cpe)}")
        if fingerprint.identity_hints:
            lines.append(
                "    Identity hints (low confidence): "
                + ", ".join(fingerprint.identity_hints)
            )
    for service_result in report.services:
        for candidate in service_result.candidates:
            score = (
                " CVSS "
                + (candidate.cvss_version + " " if candidate.cvss_version else "")
                + str(candidate.cvss_score)
                if candidate.cvss_score is not None
                else ""
            )
            kev_label = " [CISA KEV]" if candidate.kev else ""
            lines.append("[CVE] " + candidate.cve_id + score + kev_label)
            if candidate.cvss_vector:
                lines.append("      CVSS vector: " + candidate.cvss_vector)
            for reference in candidate.poc_references:
                lines.append(
                    "      PoC candidate: " + reference.title + " — " + reference.url
                    + " (not validated)"
                )
            for evidence in candidate.evidence:
                lines.append(f"      Evidence: [{evidence.source}] {evidence.url}")
            lines.append(
                "      " + service_result.fingerprint.host + ":"
                + str(service_result.fingerprint.port) + " | applicability: "
                + candidate.affected + " | confidence: " + candidate.confidence
            )
        for note in service_result.notes:
            lines.append("    Note: " + note)
    for finding in report.findings:
        location = finding.matched_at or finding.host or "unknown target"
        severity = (finding.severity or "unknown").upper()
        lines.append(f"[!] [{severity}] {finding.title} — {location}")
        if finding.port:
            lines.append(f"    Port: {finding.port}")
        if finding.description:
            lines.append(f"    Evidence: {finding.description}")
        if finding.cve_ids:
            joined_cves = ", ".join(finding.cve_ids)
            lines.append(f"    CVE: {joined_cves}")
        if finding.template_id:
            lines.append(f"    Template: {finding.template_id}")
    for candidate in report.vulnerabilities:
        score = (
            " CVSS "
            + (candidate.cvss_version + " " if candidate.cvss_version else "")
            + str(candidate.cvss_score)
            if candidate.cvss_score is not None
            else ""
        )
        kev_label = " [CISA KEV]" if candidate.kev else ""
        lines.append("[CVE] " + candidate.cve_id + score + kev_label)
        for reference in candidate.poc_references:
            lines.append(
                "      PoC candidate: " + reference.title + " — " + reference.url
                + " (not validated)"
            )
        for evidence in candidate.evidence:
            lines.append(f"      Evidence: [{evidence.source}] {evidence.url}")
        lines.append(
            "      Applicability: " + candidate.affected
            + "; confidence: " + candidate.confidence
        )
    if report.recommendations:
        lines.extend((
            "",
            "Recommended next steps (proposals only; not executed):",
            "Verify authorization and scope before manually running any command.",
        ))
        for recommendation in report.recommendations:
            lines.append(
                f"  [{recommendation.priority.upper()}] "
                f"{recommendation.target} — {recommendation.objective}"
            )
            lines.append(f"      Command: {recommendation.command}")
            integration = recommendation.tool_integration_level or "unregistered"
            adapter = (
                f"available ({recommendation.execution_profile})"
                if recommendation.tool_executable and recommendation.execution_profile
                else "not implemented for this command profile"
            )
            lines.append(
                f"      Tool integration: {integration}; APTT adapter: {adapter}"
            )
            if recommendation.tool_selection_reason:
                lines.append(f"      Tool selection: {recommendation.tool_selection_reason}")
            for constraint in recommendation.tool_constraints:
                lines.append(f"      Constraint: {constraint}")
            for kb_id in recommendation.knowledge_base_refs:
                lines.append(f"      Knowledge base: aptt kb show {kb_id}")
            lines.append(f"      Missing: {', '.join(recommendation.missing_data)}")
            lines.append(f"      Expected: {recommendation.expected_evidence}")
    if report.warnings:
        lines.extend(("", "Warnings:"))
        lines.extend(f"  - {warning}" for warning in report.warnings)
    lines.extend((
        "",
        (
            "Note: candidates are research leads; verify host applicability "
            "and backports before conclusions."
        ),
    ))
    return "\n".join(lines)


def _read_bounded_input(stream: TextIO) -> str:
    raw = stream.read(MAX_SCAN_INPUT_CHARS + 1)
    if len(raw) > MAX_SCAN_INPUT_CHARS:
        raise ValueError(
            f"input exceeds the {MAX_SCAN_INPUT_CHARS:,}-character limit"
        )
    return raw


def _analyze(
    input_name: str,
    input_format: str,
    output: str | None,
    as_json: bool,
    enrich: bool = True,
    store: bool = True,
    paste: bool = False,
    engagement_id: str | None = None,
    raw_text: str | None = None,
) -> int:
    from vre.application.assessment import import_scan_report

    try:
        if raw_text is not None:
            raw = raw_text
            source_name = "interactive paste"
        elif paste:
            print(
                "Paste scanner output below. Enter .end on a separate line to analyze.",
                file=sys.stderr,
            )
            pasted_lines: list[str] = []
            total_chars = 0
            while True:
                line = sys.stdin.readline(MAX_SCAN_INPUT_CHARS - total_chars + 6)
                if not line:
                    break
                if line.strip() == ".end":
                    break
                total_chars += len(line)
                if total_chars > MAX_SCAN_INPUT_CHARS:
                    raise ValueError(
                        f"input exceeds the {MAX_SCAN_INPUT_CHARS:,}-character limit"
                    )
                pasted_lines.append(line)
            raw = "".join(pasted_lines)
            source_name = "interactive paste"
        elif input_name == "-":
            raw = _read_bounded_input(sys.stdin)
            source_name = "stdin"
        else:
            with Path(input_name).open("r", encoding="utf-8", newline="") as input_stream:
                raw = _read_bounded_input(input_stream)
            source_name = input_name

        report_id, report = import_scan_report(
            raw,
            input_format=input_format,
            source_name=source_name,
            engagement_id=engagement_id,
            enrich=enrich,
            store=store,
        )
    except (OSError, UnicodeError, ScanParseError, ValueError) as exc:
        print(f"aptt: {exc}", file=sys.stderr)
        return 2

    if output:
        try:
            Path(output).write_text(
                json.dumps(report.model_dump(mode="json"), ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
        except OSError as exc:
            print(f"aptt: could not write report to {output}: {exc}", file=sys.stderr)
            return 2
        print(f"Report written to {output}")
        if report_id is not None:
            print(f"Saved to APTT history as report #{report_id}")
    elif as_json:
        print(json.dumps(report.model_dump(mode="json"), ensure_ascii=False, indent=2))
    else:
        print(_render_text(report))
        if report_id is not None:
            print(f"Saved to APTT history as report #{report_id}")
    return 0

def _is_loopback_host(host: str) -> bool:
    """Return whether an API bind address is explicitly loopback-only."""
    normalized = host.strip().strip("[]").casefold()
    if normalized == "localhost":
        return True
    try:
        return ipaddress.ip_address(normalized).is_loopback
    except ValueError:
        return False


def run(argv: Sequence[str] | None = None) -> None:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "info":
        print_banner()
        print_project_info()
        return
    if args.command == "shell":
        from vre.cli.shell import run_shell

        run_shell(parser, run)
        return
    if args.command == "tui":
        from vre.cli.branding import print_tui_banner
        from vre.cli.tui import run_textual_workspace

        print_tui_banner()
        run_textual_workspace()
        return
    if args.command == "manual":
        from vre.cli.shell import run_shell

        initial_command = "manual"
        if args.stage_id is not None:
            initial_command += f" {args.stage_id}"
        run_shell(parser, run, initial_command=initial_command)
        return
    if args.command is None:
        interactive_requested = os.environ.get("APTT_INTERACTIVE") == "1"
        if not ((sys.stdin.isatty() and sys.stdout.isatty()) or interactive_requested):
            parser.print_help()
            return
        print("\n  APTT // SELECT INTERFACE\n")
        print("  [1] TUI  — Operator Workspace")
        print("  [2] CLI  — Interactive Command Shell")
        try:
            choice = input("\n  Select interface [1/2]: ").strip().casefold()
        except (EOFError, KeyboardInterrupt):
            print()
            return
        if choice in {"1", "tui"}:
            from vre.cli.branding import print_tui_banner
            from vre.cli.tui import run_textual_workspace

            print_tui_banner()
            run_textual_workspace()
        elif choice in {"2", "cli", "shell"}:
            from vre.cli.shell import run_shell

            run_shell(parser, run)
        elif choice:
            print(f"Unknown interface: {choice}", file=sys.stderr)
        return
    if args.command == "poc":
        from vre.poc_engine import (
            add_poc_revision,
            create_poc,
            get_poc,
            get_poc_revision,
            list_poc_execution_attempts,
            list_poc_execution_events,
            list_poc_revisions,
            list_poc_validations,
            list_pocs,
            record_poc_execution_result,
            resolve_poc_context,
            start_poc_execution_attempt,
            validate_poc,
        )

        def emit_poc(value: object, as_json: bool) -> None:
            del as_json
            print(json.dumps(value, ensure_ascii=False, indent=2, default=str))

        try:
            if args.poc_action == "source":
                from vre.poc_sources import (
                    assess_poc_source_applicability,
                    import_reviewed_public_poc_source,
                    inspect_public_poc_source,
                    search_public_poc_repositories,
                )

                if args.poc_source_action == "applicability":
                    source_claims = json.loads(args.source_claims_json)
                    target_evidence = json.loads(args.target_evidence_json)
                    if not isinstance(source_claims, dict) or not isinstance(target_evidence, dict):
                        raise ValueError("Applicability inputs must be JSON objects.")
                    result = assess_poc_source_applicability(
                        source_claims=source_claims,
                        target_evidence=target_evidence,
                    )
                elif args.poc_source_action == "search":
                    result = search_public_poc_repositories(
                        cve_ids=args.cve,
                        cwe_ids=args.cwe,
                        terms=args.term,
                        limit=args.limit,
                        timeout_seconds=args.timeout,
                    )
                elif args.poc_source_action == "inspect":
                    result = inspect_public_poc_source(
                        args.url, timeout_seconds=args.timeout
                    )
                else:
                    result = import_reviewed_public_poc_source(
                        source_url=args.url,
                        title=args.title,
                        purpose=args.purpose,
                        author=args.author,
                        poc_type=args.type,
                        source_review_acknowledged=args.acknowledge_source_review,
                        license_reviewed=args.acknowledge_license_review,
                        expected_source_sha256=args.expected_source_sha256,
                        expected_license_spdx_id=args.expected_license_spdx_id,
                        timeout_seconds=args.timeout,
                        engagement_id=args.engagement_id,
                        finding_id=args.finding_id,
                        cve_ids=args.cve,
                        cwe_ids=args.cwe,
                    )
                emit_poc(result, args.json)
            elif args.poc_action == "context":
                engagement_id = args.engagement_id
                if not engagement_id:
                    try:
                        from vre.application.context import WorkspaceContextService

                        active = WorkspaceContextService().restore().engagement
                        engagement_id = (
                            str(active.engagement_id) if active is not None else None
                        )
                    except (OSError, RuntimeError, TypeError, ValueError):
                        engagement_id = None
                context = resolve_poc_context(
                    engagement_id=engagement_id,
                    finding_id=args.finding_id,
                    cve_ids=args.cve,
                    cwe_ids=args.cwe,
                )
                emit_poc(context, args.json)
            elif args.poc_action == "create":
                source = Path(args.source).read_text(encoding="utf-8")
                source_reference = {}
                if args.validation_contract_json:
                    validation_contract = json.loads(args.validation_contract_json)
                    if not isinstance(validation_contract, dict):
                        raise ValueError("--validation-contract-json must contain a JSON object.")
                    source_reference["validation_contract"] = validation_contract
                record = create_poc(
                    title=args.title, purpose=args.purpose, origin=args.origin,
                    language=args.language, source_code=source, author=args.author,
                    runtime=args.runtime, engagement_id=args.engagement_id,
                    finding_id=args.finding_id, cve_ids=args.cve, cwe_ids=args.cwe,
                    source_reference=source_reference,
                )
                emit_poc(record.model_dump(mode="json"), args.json)
            elif args.poc_action == "generate-from-finding":
                from vre.poc_engine import generate_diagnostic_pocs_for_finding

                engagement_id = args.engagement_id
                if not engagement_id:
                    from vre.application.context import WorkspaceContextService

                    active = WorkspaceContextService().restore().engagement
                    engagement_id = (
                        str(active.engagement_id) if active is not None else None
                    )
                if not engagement_id:
                    raise ValueError(
                        "Select an active Engagement or pass --engagement-id."
                    )
                result = generate_diagnostic_pocs_for_finding(
                    engagement_id=engagement_id,
                    finding_id=args.finding_id,
                    author=args.author,
                    timeout_seconds=args.timeout,
                    parameter_name=args.parameter_name,
                    reflection_marker=args.reflection_marker,
                )
                print(json.dumps(result, ensure_ascii=False, indent=2, default=str))
            elif args.poc_action == "generate-exploit-from-finding":
                from vre.poc_engine import generate_exploit_poc_scaffold_for_finding

                engagement_id = args.engagement_id
                if not engagement_id:
                    from vre.application.context import WorkspaceContextService

                    active = WorkspaceContextService().restore().engagement
                    engagement_id = (
                        str(active.engagement_id) if active is not None else None
                    )
                if not engagement_id:
                    raise ValueError(
                        "Select an active Engagement or pass --engagement-id."
                    )
                result = generate_exploit_poc_scaffold_for_finding(
                    engagement_id=engagement_id,
                    finding_id=args.finding_id,
                    author=args.author,
                )
                print(json.dumps(result, ensure_ascii=False, indent=2, default=str))
            elif args.poc_action == "generate-diagnostic":
                from vre.poc_generation import build_diagnostic_poc_source

                generated = build_diagnostic_poc_source(
                    template=args.template,
                    timeout_seconds=args.timeout,
                    expected_status=args.expected_status,
                    header_name=args.header_name,
                    header_value=args.header_value,
                    body_marker=args.body_marker,
                    parameter_name=args.parameter_name,
                    reflection_marker=args.reflection_marker,
                    cwe_ids=args.cwe,
                )
                record = create_poc(
                    title=args.title,
                    purpose=args.purpose,
                    origin="generated_diagnostic",
                    poc_type="diagnostic",
                    language="python",
                    source_code=str(generated["source_code"]),
                    author=args.author,
                    engagement_id=args.engagement_id,
                    finding_id=args.finding_id,
                    cve_ids=args.cve,
                    cwe_ids=args.cwe,
                    source_reference={
                        "generator": generated["generator"],
                        "generator_version": generated["generator_version"],
                        "template": generated["template"],
                        "parameters": generated["parameters"],
                        "execution_note": generated["execution_note"],
                        "usage_guide": generated["usage_guide"],
                        "validation_contract": generated["validation_contract"],
                    },
                )
                revision = next(
                    item for item in list_poc_revisions(record.poc_id)
                    if item.revision_number == record.current_revision
                )
                emit_poc({
                    "poc": record.model_dump(mode="json"),
                    "revision": revision.model_dump(mode="json"),
                    "generation": {
                        key: value for key, value in generated.items()
                        if key != "source_code"
                    },
                    "execution_performed": False,
                    "network_requests_performed": 0,
                }, args.json)
            elif args.poc_action == "list":
                emit_poc(
                    [item.model_dump(mode="json") for item in list_pocs(
                        engagement_id=args.engagement_id, finding_id=args.finding_id
                    )],
                    args.json,
                )
            elif args.poc_action == "show":
                record = get_poc(args.poc_id)
                if record is None:
                    raise ValueError("PoC not found.")
                emit_poc({
                    "poc": record.model_dump(mode="json"),
                    "revisions": [item.model_dump(mode="json")
                                  for item in list_poc_revisions(args.poc_id)],
                    "validations": [item.model_dump(mode="json")
                                    for item in list_poc_validations(args.poc_id)],
                    "execution_attempts": [
                        item.model_dump(mode="json")
                        for item in list_poc_execution_attempts(args.poc_id)
                    ],
                    "execution_history": [
                        {
                            "attempt_id": item.attempt_id,
                            "events": list_poc_execution_events(item.attempt_id),
                        }
                        for item in list_poc_execution_attempts(args.poc_id)
                    ],
                }, args.json)
            elif args.poc_action == "revise":
                source = Path(args.source).read_text(encoding="utf-8")
                source_reference = {}
                if args.validation_contract_json:
                    validation_contract = json.loads(args.validation_contract_json)
                    if not isinstance(validation_contract, dict):
                        raise ValueError("--validation-contract-json must contain a JSON object.")
                    source_reference["validation_contract"] = validation_contract
                revision = add_poc_revision(
                    args.poc_id,
                    source,
                    author=args.author,
                    rationale=args.rationale,
                    source_reference=source_reference,
                )
                validation = validate_poc(
                    args.poc_id, revision_number=revision.revision_number
                )
                payload = revision.model_dump(mode="json")
                payload["validation"] = validation.model_dump(mode="json")
                payload["source_executed"] = False
                emit_poc(payload, args.json)
            elif args.poc_action == "edit":
                import shlex
                import subprocess
                import tempfile

                record = get_poc(args.poc_id)
                if record is None:
                    raise ValueError("PoC not found.")
                current = get_poc_revision(args.poc_id, record.current_revision)
                if current is None:
                    raise ValueError("Current PoC revision not found.")
                editor = args.editor or os.environ.get("VISUAL") or os.environ.get("EDITOR")
                if not editor:
                    raise ValueError(
                        "Set VISUAL or EDITOR, or pass --editor to open the PoC editor."
                    )
                editor_argv = shlex.split(editor)
                if not editor_argv:
                    raise ValueError("The configured editor command is empty.")
                extension = {
                    "python": ".py",
                    "powershell": ".ps1",
                    "bash": ".sh",
                    "javascript": ".js",
                }.get(record.language, ".txt")
                with tempfile.TemporaryDirectory(prefix="aptt-poc-") as directory:
                    source_path = Path(directory) / f"{args.poc_id}{extension}"
                    source_path.write_text(current.source_code, encoding="utf-8")
                    completed = subprocess.run([*editor_argv, str(source_path)], check=False)
                    if completed.returncode != 0:
                        raise ValueError(
                            "Editor exited with status "
                            f"{completed.returncode}; no revision was saved."
                        )
                    edited_source = source_path.read_text(encoding="utf-8")
                if edited_source == current.source_code:
                    emit_poc({
                        "poc_id": args.poc_id,
                        "revision_number": current.revision_number,
                        "changed": False,
                        "message": "No source changes detected; no revision was created.",
                    }, args.json)
                else:
                    revision = add_poc_revision(
                        args.poc_id,
                        edited_source,
                        author=args.author,
                        rationale=args.rationale,
                    )
                    validation = validate_poc(
                        args.poc_id, revision_number=revision.revision_number
                    )
                    revision_payload = revision.model_dump(mode="json")
                    payload = dict(revision_payload)
                    payload["revision"] = revision_payload
                    payload["validation"] = validation.model_dump(mode="json")
                    payload["changed"] = True
                    payload["previous_revision_preserved"] = True
                    payload["source_executed"] = False
                    emit_poc(payload, args.json)
            elif args.poc_action == "validate":
                result = validate_poc(args.poc_id, revision_number=args.revision)
                emit_poc(result.model_dump(mode="json"), args.json)
                if result.status == "failed":
                    raise SystemExit(1)
            elif args.poc_action == "start":
                attempt = start_poc_execution_attempt(
                    args.poc_id,
                    actor=args.actor,
                    idempotency_key=args.idempotency_key or str(uuid4()),
                    risk_acknowledged=args.acknowledge_risk,
                    acknowledgement_reason=args.reason,
                    revision_number=args.revision,
                )
                emit_poc({
                    "attempt": attempt.model_dump(mode="json"),
                    "source_execution_performed": False,
                    "operator_execution_required": True,
                }, args.json)
            elif args.poc_action == "run":
                import shlex
                import subprocess
                import tempfile

                record = get_poc(args.poc_id)
                if record is None:
                    raise ValueError("PoC not found.")
                selected_revision = args.revision or record.current_revision
                revision = get_poc_revision(args.poc_id, selected_revision)
                if revision is None:
                    raise ValueError("PoC revision not found.")
                default_runtimes = {
                    "python": sys.executable,
                    "py": sys.executable,
                    "python3": sys.executable,
                    "bash": "bash",
                    "powershell": "pwsh",
                    "javascript": "node",
                    "typescript": "tsx",
                    "php": "php",
                    "ruby": "ruby",
                    "go": "go run",
                    "java": "java",
                }
                runtime_command = args.runtime or record.runtime or default_runtimes.get(
                    record.language.strip().lower()
                )
                if not runtime_command:
                    raise ValueError(
                        "No default runtime is registered for this language; "
                        "provide --runtime with the interpreter or launcher command."
                    )
                runtime_argv = shlex.split(runtime_command)
                if not runtime_argv:
                    raise ValueError("Runtime command cannot be empty.")
                extension = {
                    "python": ".py", "py": ".py", "python3": ".py",
                    "bash": ".sh", "powershell": ".ps1", "javascript": ".js",
                    "typescript": ".ts", "php": ".php", "ruby": ".rb",
                    "go": ".go", "java": ".java", "csharp": ".cs",
                }.get(record.language.strip().lower(), ".txt")
                attempt = start_poc_execution_attempt(
                    args.poc_id,
                    actor=args.actor,
                    idempotency_key=args.idempotency_key or str(uuid4()),
                    risk_acknowledged=args.acknowledge_risk,
                    acknowledgement_reason=args.reason,
                    revision_number=selected_revision,
                )
                completed = None
                execution_error = None
                execution_started = False
                with tempfile.TemporaryDirectory(prefix="aptt-poc-run-") as directory:
                    source_path = Path(directory) / f"{args.poc_id}{extension}"
                    source_path.write_text(revision.source_code, encoding="utf-8")
                    command = [*runtime_argv, str(source_path), *args.arg]
                    try:
                        completed = subprocess.run(
                            command,
                            cwd=args.cwd,
                            timeout=args.timeout,
                            capture_output=True,
                            text=True,
                            check=False,
                        )
                        execution_started = True
                    except subprocess.TimeoutExpired as exc:
                        execution_started = True
                        execution_error = exc
                    except OSError as exc:
                        execution_error = exc
                stdout = (
                    completed.stdout if completed is not None
                    else str(getattr(execution_error, "stdout", "") or "")
                )
                stderr = (
                    completed.stderr if completed is not None
                    else str(getattr(execution_error, "stderr", "") or "")
                )
                exit_code = completed.returncode if completed is not None else None
                outcome = "succeeded" if exit_code == 0 else "failed"
                summary = (
                    f"Runtime: {' '.join(runtime_argv)}; exit code: {exit_code}; "
                    f"error: {execution_error!s}; stdout: {stdout}; stderr: {stderr}"
                )[:3900]
                finalized = record_poc_execution_result(
                    attempt.attempt_id,
                    outcome=outcome,
                    summary=summary,
                    actor=args.actor,
                    task_id=attempt.task_id,
                )
                emit_poc({
                    "attempt": finalized.model_dump(mode="json"),
                    "events": list_poc_execution_events(attempt.attempt_id),
                    "execution": {
                        "performed": execution_started,
                        "runtime_argv": runtime_argv,
                        "arguments": args.arg,
                        "exit_code": exit_code,
                        "error": str(execution_error) if execution_error else None,
                        "stdout": stdout,
                        "stderr": stderr,
                        "source_sha256": revision.source_sha256,
                        "revision_number": selected_revision,
                    },
                }, args.json)
            elif args.poc_action == "result":
                attempt = record_poc_execution_result(
                    args.attempt_id,
                    outcome=args.outcome,
                    summary=args.summary,
                    actor=args.actor,
                    task_id=args.task_id,
                    evidence_record_ids=args.evidence_id,
                )
                emit_poc({
                    "attempt": attempt.model_dump(mode="json"),
                    "events": list_poc_execution_events(args.attempt_id),
                }, args.json)
        except (OSError, UnicodeError, ValueError) as exc:
            print(f"aptt poc: {exc}", file=sys.stderr)
            raise SystemExit(2) from exc
        return
    if args.command == "kb":
        from vre.knowledge_base_cli import run_kb_cli

        kb_arguments = list(argv if argv is not None else sys.argv[1:])
        run_kb_cli(kb_arguments)
        return
    bind_host = args.host if args.command == "serve" else settings.host
    if args.command == "serve" and not _is_loopback_host(bind_host) and not (
        settings.api_token and settings.allow_non_loopback_api
    ):
        parser.error(
            "non-loopback API binding requires APTT_API_TOKEN and "
            "APTT_ALLOW_NON_LOOPBACK_API=true; use TLS for remote access"
        )
    if args.command == "worker":
        async def run_worker() -> None:
            worker_instance = TaskWorker(
                WorkerConfig(
                    worker_id=args.worker_id,
                    poll_interval_seconds=args.poll_interval,
                    lease_seconds=args.lease_seconds,
                    max_concurrency=args.concurrency,
                )
            )
            if args.once:
                claimed = await worker_instance.run_once(
                    engagement_id=args.engagement_id
                )
                print("Task processed." if claimed else "No eligible task.")
                return
            stop_event = asyncio.Event()
            loop = asyncio.get_running_loop()
            try:
                import signal

                for signal_name in ("SIGINT", "SIGTERM"):
                    signal_value = getattr(signal, signal_name, None)
                    if signal_value is not None:
                        try:
                            loop.add_signal_handler(signal_value, stop_event.set)
                        except (NotImplementedError, RuntimeError):
                            signal.signal(
                                signal_value,
                                lambda _signum, _frame: loop.call_soon_threadsafe(
                                    stop_event.set
                                ),
                            )
                await worker_instance.run_forever(stop_event)
            finally:
                print("APTT Worker stopped.")

        try:
            asyncio.run(run_worker())
        except (ValueError, RuntimeError) as exc:
            print(f"aptt worker: {exc}", file=sys.stderr)
            raise SystemExit(2) from exc
        return
    if args.command == "analyze":
        raise SystemExit(
            _analyze(
                args.input, args.format, args.output, args.json,
                not args.no_enrich, not args.no_store, args.paste, args.engagement_id,
            )
        )
    if args.command == "history":
        if args.history_action == "compare":
            before = get_report(args.before_id)
            after = get_report(args.after_id)
            if before is None or after is None:
                print("aptt: one or both report IDs were not found", file=sys.stderr)
                raise SystemExit(2)
            result = compare_reports(before, after)
            if args.json:
                print(json.dumps(result, ensure_ascii=False, indent=2, default=str))
            else:
                print(f"Comparing report #{args.before_id} → #{args.after_id}")
                for section in ("hosts", "services", "findings", "vulnerabilities"):
                    item = result[section]
                    print(
                        f"{section.title()}: +{len(item['added'])} "
                        f"-{len(item['removed'])} ~{len(item['changed'])} "
                        f"={item['unchanged']}"
                    )
        elif args.history_action == "show":
            report = get_report(args.report_id)
            if report is None:
                print(f"aptt: report #{args.report_id} not found", file=sys.stderr)
                raise SystemExit(2)
            if args.json:
                print(json.dumps(report.model_dump(mode="json"), ensure_ascii=False, indent=2))
            else:
                print(_render_text(report))
        else:
            reports = list_reports(engagement_id=getattr(args, "engagement_id", None))
            if not reports:
                print("No saved reports yet. Run `aptt analyze <file>` first.")
            else:
                print("ID  CREATED AT                 PARSER          SERVICES  FINDINGS  CVEs")
                for item in reports:
                    created_at = item["created_at"]
                    created_at_text = (
                        created_at.strftime("%Y-%m-%d %H:%M:%S %Z").strip()
                        if isinstance(created_at, datetime)
                        else str(created_at).replace("T", " ", 1)[:26]
                    )
                    print(
                        f"{item['id']:<3} {created_at_text:<26} "
                        f"{item['parser']:<15} {item['service_count']:<9} "
                        f"{item['finding_count']:<9} {item['vulnerability_count']}"
                    )
        return
    if args.command == "timeline":
        if get_engagement(args.engagement_id) is None:
            print("aptt: engagement was not found", file=sys.stderr)
            raise SystemExit(2)
        if not 1 <= args.limit <= 500:
            print("aptt: timeline limit must be between 1 and 500", file=sys.stderr)
            raise SystemExit(2)
        events = get_engagement_timeline(args.engagement_id, limit=args.limit)
        print(json.dumps(
            [item.model_dump(mode="json") for item in events],
            ensure_ascii=False,
            indent=2,
        ))
        return
    if args.command == "findings":
        if args.finding_action == "list":
            if get_engagement(args.engagement_id) is None:
                print("aptt: engagement was not found", file=sys.stderr)
                raise SystemExit(2)
            records = get_engagement_findings(args.engagement_id)
            print(json.dumps(
                [item.model_dump(mode="json") for item in records],
                ensure_ascii=False,
                indent=2,
            ))
        elif args.finding_action == "set-status":
            try:
                update_finding_status(
                    args.engagement_id,
                    args.finding_id,
                    args.status,
                    actor=args.actor,
                    note=args.note,
                )
            except ValueError as exc:
                print(f"aptt: {exc}", file=sys.stderr)
                raise SystemExit(2) from exc
            print(
                f"Finding {args.finding_id} status set to {args.status} "
                f"in engagement {args.engagement_id}."
            )
        elif args.finding_action == "events":
            if get_engagement(args.engagement_id) is None:
                print("aptt: engagement was not found", file=sys.stderr)
                raise SystemExit(2)
            if not any(
                item.finding_id == args.finding_id
                for item in get_engagement_findings(args.engagement_id)
            ):
                print(
                    "aptt: finding was not found in the selected engagement",
                    file=sys.stderr,
                )
                raise SystemExit(2)
            records = list_finding_events(args.engagement_id, args.finding_id)
            print(json.dumps(
                [item.model_dump(mode="json") for item in records],
                ensure_ascii=False,
                indent=2,
            ))
        else:
            parser.parse_args(["findings", "--help"])
        return
    if args.command == "recommendations":
        if args.recommendation_action == "list":
            engagement = get_engagement(args.engagement_id)
            if engagement is None:
                print("aptt: engagement was not found", file=sys.stderr)
                raise SystemExit(2)
            records = get_engagement_recommendations(args.engagement_id)
            print(json.dumps(
                [item.model_dump(mode="json") for item in records],
                ensure_ascii=False,
                indent=2,
            ))
        elif args.recommendation_action == "set-status":
            if not recommendation_exists(args.recommendation_id, args.engagement_id):
                print(
                    f"aptt: recommendation {args.recommendation_id!r} was not found "
                    "in saved report history",
                    file=sys.stderr,
                )
                raise SystemExit(2)
            if args.engagement_id is not None:
                engagement = get_engagement(args.engagement_id)
                if engagement is None or engagement.status != "active":
                    print("aptt: engagement was not found or is not active", file=sys.stderr)
                    raise SystemExit(2)
            update_recommendation_status(
                args.recommendation_id, args.status, args.engagement_id
            )
            print(
                f"Recommendation {args.recommendation_id} status updated to "
                f"{args.status}."
            )
        else:
            parser.parse_args(["recommendations", "--help"])
        return
    if args.command == "operations":
        try:
            if args.operation_action == "list":
                if args.stage is not None:
                    operations_found = list_stage_operations(args.stage)
                    if args.domain is not None:
                        operations_found = [
                            item for item in operations_found
                            if item["domain"] == args.domain
                        ]
                else:
                    operations_found = list_core_operations(domain=args.domain)
                print(json.dumps(
                    operations_found,
                    ensure_ascii=False,
                    indent=2,
                ))
            elif args.operation_action == "discover":
                from vre.core.discovery import build_assessment_discovery_plan

                assessment_profile = args.assessment_profile
                engagement_id = args.engagement_id
                if engagement_id is None:
                    from vre.application.context import WorkspaceContextService

                    active_context = WorkspaceContextService().restore()
                    if active_context.engagement is not None:
                        engagement_id = str(active_context.engagement.engagement_id)
                if engagement_id is not None:
                    engagement = get_engagement(engagement_id)
                    if engagement is None or engagement.status != "active":
                        raise ValueError("Discovery requires an active Engagement.")
                    assessment_profile = str(engagement.assessment_profile)
                discovery = build_assessment_discovery_plan(
                    entry_point_type=args.entry_point_type,
                    assessment_profile=assessment_profile,
                    registry=tuple(list_core_operations()),
                )
                if args.json:
                    print(json.dumps(discovery, ensure_ascii=False, indent=2))
                else:
                    print(
                        f"Entry point: {discovery['entry_point_type']} "
                        f"({discovery.get('entry_point_domain') or 'unclassified'})"
                    )
                    print(f"Status: {discovery['status']}")
                    for candidate in discovery["candidates"]:
                        print(
                            f"- {candidate['operation_id']} · {candidate['phase']} · "
                            f"{candidate['status']}"
                        )
                    for limitation in discovery["limitations"]:
                        print(f"Note: {limitation}")
            elif args.operation_action == "refresh":
                engagement = get_engagement(args.engagement_id)
                if engagement is None:
                    raise ValueError(f"Unknown engagement: {args.engagement_id}")
                if engagement.status != "active":
                    raise ValueError("Engagement is not active.")
                operation_inputs = json.loads(args.inputs_by_operation_json)
                evidence = json.loads(args.evidence_json)
                evidence_sources = json.loads(args.evidence_sources_json)
                if not isinstance(operation_inputs, dict) or any(
                    not (
                        isinstance(value, dict)
                        or (
                            isinstance(value, list)
                            and all(isinstance(item, dict) for item in value)
                        )
                    )
                    for value in operation_inputs.values()
                ):
                    raise ValueError(
                        "--inputs-by-operation-json must map operation IDs to JSON "
                        "objects or arrays of objects."
                    )
                if not isinstance(evidence, list) or any(
                    not isinstance(item, str) for item in evidence
                ):
                    raise ValueError("--evidence-json must contain a JSON string list.")
                if not isinstance(evidence_sources, list) or any(
                    not isinstance(item, dict) for item in evidence_sources
                ):
                    raise ValueError(
                        "--evidence-sources-json must contain a JSON object list."
                    )
                verified_evidence = resolve_core_evidence_sources(
                    args.engagement_id,
                    evidence_sources,
                    load_kubernetes_analysis=get_kubernetes_assessment_analysis,
                    load_sbom_document=get_engagement_sbom_document,
                    load_network_report=get_engagement_report_source,
                    load_web_report=get_engagement_report_source,
                    load_source_code_report=get_engagement_report_source,
                )
                reviewed_artifact_evidence = resolve_core_task_artifact_evidence(
                    args.engagement_id
                )
                for category, record in reviewed_artifact_evidence.items():
                    current = verified_evidence.setdefault(
                        category,
                        {"resolver": "combined_verified_sources", "sources": []},
                    )
                    current["sources"].extend(record["sources"])
                refreshed = build_campaign_operation_candidates(
                    engagement=engagement.model_dump(mode="json"),
                    inputs_by_operation=operation_inputs,
                    evidence=evidence,
                    verified_evidence=verified_evidence,
                )
                print(json.dumps(refreshed, ensure_ascii=False, indent=2, default=str))
            elif args.operation_action == "history":
                engagement = get_engagement(args.engagement_id)
                if engagement is None:
                    raise ValueError(f"Unknown engagement: {args.engagement_id}")
                if not 1 <= args.limit <= 500:
                    raise ValueError("--limit must be between 1 and 500.")
                plans = list_core_operation_plans(
                    args.engagement_id,
                    operation_id=args.operation_id,
                    limit=args.limit,
                )
                print(json.dumps(plans, ensure_ascii=False, indent=2))
            elif args.operation_action == "task-results":
                engagement = get_engagement(args.engagement_id)
                if engagement is None:
                    raise ValueError(f"Unknown engagement: {args.engagement_id}")
                results = list_core_operation_task_results(
                    args.engagement_id, args.plan_id
                )
                print(json.dumps(
                    {"task_results": results, "evidence_promotion": "requires_semantic_review"},
                    ensure_ascii=False,
                    indent=2,
                    default=str,
                ))
            elif args.operation_action == "handoff":
                engagement = get_engagement(args.engagement_id)
                if engagement is None:
                    raise ValueError(f"Unknown engagement: {args.engagement_id}")
                stored_plan = get_core_operation_plan(args.engagement_id, args.plan_id)
                if stored_plan is None:
                    raise ValueError("Core operation plan was not found in this engagement.")
                handoff = handoff_core_operation_plan(
                    engagement_id=args.engagement_id,
                    engagement=engagement,
                    stored_plan=stored_plan,
                    target=args.target,
                    tool_id=args.tool_id,
                    idempotency_key=args.idempotency_key,
                    created_by=args.created_by,
                    approval_required=args.approval_required,
                    third_party=(
                        None if args.third_party is None else args.third_party == "true"
                    ),
                )
                print(json.dumps(
                    handoff, ensure_ascii=False, indent=2, default=str
                ))
            elif args.operation_action == "handoffs":
                engagement = get_engagement(args.engagement_id)
                if engagement is None:
                    raise ValueError(f"Unknown engagement: {args.engagement_id}")
                if bool(args.before_created_at) != bool(args.before_handoff_id):
                    raise ValueError(
                        "--before-created-at and --before-handoff-id must be supplied together."
                    )
                if not 1 <= args.limit <= 500:
                    raise ValueError("--limit must be between 1 and 500.")
                cursor_created_at = (
                    datetime.fromisoformat(args.before_created_at)
                    if args.before_created_at else None
                )
                if cursor_created_at is not None and (
                    cursor_created_at.tzinfo is None
                    or cursor_created_at.utcoffset() is None
                ):
                    raise ValueError("--before-created-at must include a timezone.")
                rows = list_core_operation_handoffs(
                    args.engagement_id,
                    plan_id=args.plan_id,
                    limit=args.limit + 1,
                    before_created_at=cursor_created_at,
                    before_handoff_id=args.before_handoff_id,
                )
                has_more = len(rows) > args.limit
                handoffs = rows[:args.limit]
                for item in handoffs:
                    item["resume_command"] = [
                        "aptt", "operations", "handoff",
                        "--engagement-id", args.engagement_id,
                        "--plan-id", str(item["plan_id"]),
                        "--target", str(item["target"]),
                        "--tool-id", str(item["tool_id"]),
                        "--idempotency-key", str(item["idempotency_key"]),
                        "--created-by", str(item["created_by"]),
                    ]
                output: object = handoffs
                if args.page_info:
                    last = handoffs[-1] if has_more and handoffs else None
                    output = {
                        "engagement_id": args.engagement_id,
                        "handoffs": handoffs,
                        "has_more": has_more,
                        "next_cursor": (
                            {
                                "created_at": last["created_at"],
                                "handoff_id": last["handoff_id"],
                            }
                            if last else None
                        ),
                        "automatic_execution": False,
                    }
                print(json.dumps(output, ensure_ascii=False, indent=2, default=str))
            elif args.operation_action == "reviews":
                engagement = get_engagement(args.engagement_id)
                if engagement is None:
                    raise ValueError(f"Unknown engagement: {args.engagement_id}")
                reviews = list_core_task_artifact_reviews(args.engagement_id, args.plan_id)
                print(json.dumps(reviews, ensure_ascii=False, indent=2, default=str))
            elif args.operation_action == "review-artifact":
                engagement = get_engagement(args.engagement_id)
                if engagement is None or engagement.status != "active":
                    raise ValueError("Engagement was not found or is not active.")
                stored_plan = get_core_operation_plan(args.engagement_id, args.plan_id)
                if stored_plan is None:
                    raise ValueError("Core operation plan was not found in this engagement.")
                operation = next(
                    (item for item in list_core_operations()
                     if item["operation_id"] == stored_plan["operation_id"]),
                    None,
                )
                if operation is None:
                    raise ValueError("Core operation is no longer registered.")
                review = review_core_task_artifact(
                    args.engagement_id, args.plan_id, args.artifact_id,
                    decision=args.decision, evidence_category=args.evidence_category,
                    allowed_categories=operation["expected_evidence"],
                    actor=args.actor, rationale=args.rationale,
                )
                result = {"review": review}
                from vre.core.operation_feedback import (
                    refresh_core_operation_candidates_after_task,
                )
                result["feedback_refresh"] = (
                    refresh_core_operation_candidates_after_task(
                        str(review["task_id"]),
                        actor=args.actor,
                        refresh_revision=str(review["review_id"]),
                    )
                )
                if args.decision == "accepted":
                    verified_evidence = resolve_core_evidence_sources(
                        args.engagement_id,
                        [],
                        load_kubernetes_analysis=get_kubernetes_assessment_analysis,
                        load_sbom_document=get_engagement_sbom_document,
                        load_network_report=get_engagement_report_source,
                        load_web_report=get_engagement_report_source,
                        load_source_code_report=get_engagement_report_source,
                    )
                    reviewed_artifact_evidence = resolve_core_task_artifact_evidence(
                        args.engagement_id
                    )
                    for category, record in reviewed_artifact_evidence.items():
                        current = verified_evidence.setdefault(
                            category,
                            {"resolver": "combined_verified_sources", "sources": []},
                        )
                        current["sources"].extend(record["sources"])
                    result["campaign_refresh"] = build_campaign_operation_candidates(
                        engagement=engagement.model_dump(mode="json"),
                        inputs_by_operation={},
                        evidence=(),
                        verified_evidence=verified_evidence,
                    )
                print(json.dumps(result, ensure_ascii=False, indent=2, default=str))
            elif args.operation_action == "plan":
                engagement_id = args.engagement_id
                if engagement_id is None:
                    from vre.application.context import WorkspaceContextService

                    active_context = WorkspaceContextService().restore()
                    if active_context.engagement is None:
                        raise ValueError(
                            "No active assessment context. Open a stage first with "
                            "'aptt stages open <stage_id>'."
                        )
                    engagement_id = str(active_context.engagement.engagement_id)
                engagement = get_engagement(engagement_id)
                if engagement is None:
                    raise ValueError(f"Unknown engagement: {engagement_id}")
                if engagement.status != "active":
                    raise ValueError("Engagement is not active.")
                entry_point = args.entry_point or str(engagement.lifecycle_entry_point)
                inputs = json.loads(args.inputs_json)
                evidence = json.loads(args.evidence_json)
                evidence_sources = json.loads(args.evidence_sources_json)
                if not isinstance(inputs, dict):
                    raise ValueError("--inputs-json must contain a JSON object.")
                if not isinstance(evidence, list) or any(
                    not isinstance(item, str) for item in evidence
                ):
                    raise ValueError("--evidence-json must contain a JSON string list.")
                if not isinstance(evidence_sources, list) or any(
                    not isinstance(item, dict) for item in evidence_sources
                ):
                    raise ValueError(
                        "--evidence-sources-json must contain a JSON object list."
                    )
                source_feedback = None
                supplied_source = (
                    args.source_task_id, args.source_attempt, args.candidate_key
                )
                if any(value is not None for value in supplied_source):
                    from vre.core.campaign_discovery import (
                        resolve_worker_feedback_candidate,
                    )

                    source_feedback = resolve_worker_feedback_candidate(
                        engagement_id=engagement_id,
                        source_task_id=args.source_task_id or "",
                        source_attempt=args.source_attempt,
                        candidate_key=args.candidate_key or "",
                        operation_id=args.operation_id,
                        entry_point=entry_point,
                        events=list_all_engagement_core_operation_refreshes(engagement_id),
                    )
                verified_evidence = resolve_core_evidence_sources(
                    engagement_id,
                    evidence_sources,
                    load_kubernetes_analysis=get_kubernetes_assessment_analysis,
                    load_sbom_document=get_engagement_sbom_document,
                    load_network_report=get_engagement_report_source,
                    load_web_report=get_engagement_report_source,
                    load_source_code_report=get_engagement_report_source,
                )
                reviewed_artifact_evidence = resolve_core_task_artifact_evidence(
                    engagement_id
                )
                for category, record in reviewed_artifact_evidence.items():
                    current = verified_evidence.setdefault(
                        category,
                        {"resolver": "combined_verified_sources", "sources": []},
                    )
                    current["sources"].extend(record["sources"])
                plan = build_operation_plan(
                    engagement=engagement.model_dump(mode="json"),
                    operation_id=args.operation_id,
                    entry_point=entry_point,
                    inputs=inputs,
                    evidence=evidence,
                    verified_evidence=verified_evidence,
                )
                stored = save_core_operation_plan(
                    engagement_id,
                    request={
                        "operation_id": args.operation_id,
                        "entry_point": entry_point,
                        "inputs": inputs,
                        "evidence": evidence,
                        "evidence_sources": evidence_sources,
                        "source_feedback": source_feedback,
                    },
                    plan=plan,
                    created_by="cli",
                )
                print(json.dumps({
                    **plan,
                    "plan_id": stored["plan_id"],
                    "plan_sha256": stored["plan_sha256"],
                    "created_at": stored["created_at"],
                    "created_by": stored["created_by"],
                }, ensure_ascii=False, indent=2))
            else:
                parser.parse_args(["operations", "--help"])
        except (RuntimeError, ValueError, json.JSONDecodeError) as exc:
            print(f"aptt: {exc}", file=sys.stderr)
            raise SystemExit(2) from exc
        return
    if args.command == "recon":
        if args.recon_action != "start":
            parser.parse_args(["recon", "--help"])
            return
        try:
            engagement = get_engagement(args.engagement_id)
            if engagement is None or engagement.status != "active":
                raise ValueError("Reconnaissance requires an active engagement.")
            actor = args.actor.strip()
            if not actor or len(actor) > 256:
                raise ValueError("Recon actor must contain 1 to 256 characters.")
            domain = args.domain.strip().rstrip(".").lower()
            # Let the DNS adapter perform the authoritative domain validation before
            # any task is queued, so malformed input cannot create a partial workflow.
            from vre.tools.dnsx import DnsxAdapter
            domain = DnsxAdapter.normalize_target(domain)
            run_id = (args.run_id or str(uuid4())).strip()
            if not run_id or len(run_id) > 80:
                raise ValueError("Recon run ID must contain 1 to 80 characters.")
            third_party = (
                True if args.third_party == "yes"
                else False if args.third_party == "no"
                else None
            )
            specifications = [
                {
                    "task_type": "external_reconnaissance",
                    "target": domain,
                    "action": ScopeAction.PASSIVE_COLLECTION,
                    "tool_id": "subfinder",
                    "idempotency_key": f"recon:{run_id}:subfinder",
                    "input_data": {"workflow": "external_reconnaissance", "run_id": run_id},
                },
                {
                    "task_type": "dns_inventory",
                    "target": domain,
                    "action": ScopeAction.LOW_IMPACT_DISCOVERY,
                    "tool_id": "dnsx",
                    "idempotency_key": f"recon:{run_id}:dnsx",
                    "input_data": {"workflow": "external_reconnaissance", "run_id": run_id},
                },
            ]
            if args.include_httpx:
                specifications.append({
                    "task_type": "web_service_discovery",
                    "target": f"https://{domain}",
                    "action": ScopeAction.LOW_IMPACT_DISCOVERY,
                    "tool_id": "httpx",
                    "idempotency_key": f"recon:{run_id}:httpx",
                    "input_data": {"workflow": "external_reconnaissance", "run_id": run_id},
                })
            queued = [
                create_task(
                    engagement_id=args.engagement_id,
                    created_by=actor,
                    third_party=third_party,
                    approval_required=False,
                    **specification,
                )
                for specification in specifications
            ]
            print(json.dumps({
                "workflow": "external_reconnaissance",
                "run_id": run_id,
                "engagement_id": args.engagement_id,
                "domain": domain,
                "tasks": [item.model_dump(mode="json") for item in queued],
                "summary": {
                    "created_or_reused": len(queued),
                    "queued": sum(item.status.value == "queued" for item in queued),
                    "awaiting_operator": sum(
                        item.status.value == "awaiting_operator" for item in queued
                    ),
                    "awaiting_approval": sum(
                        item.status.value == "awaiting_approval" for item in queued
                    ),
                    "blocked": sum(item.status.value == "blocked" for item in queued),
                },
                "execution": "Tasks are queued only; the configured Worker performs execution.",
            }, ensure_ascii=False, indent=2))
        except (RuntimeError, ValueError, json.JSONDecodeError) as exc:
            print(f"aptt recon: {exc}", file=sys.stderr)
            raise SystemExit(2) from exc
        return
    if args.command == "tools":
        if args.tools_action == "status":
            try:
                statuses = asyncio.run(create_default_adapter_registry().detect_all())
            except (RuntimeError, ValueError) as exc:
                print(f"aptt: tool status probe failed: {exc}", file=sys.stderr)
                raise SystemExit(2) from exc
            if args.json:
                print(json.dumps(
                    [item.model_dump(mode="json") for item in statuses],
                    ensure_ascii=False,
                    indent=2,
                ))
            else:
                for status in statuses:
                    version = f" ({status.version})" if status.version else ""
                    print(
                        f"{status.tool_id:<14} "
                        f"{'available' if status.available else 'unavailable'}{version}"
                    )
                    print(f"    {status.reason}")
        elif args.tools_action == "list":
            capabilities = create_default_tool_registry().list(
                domain=args.domain,
                action=args.action,
                platform=args.platform,
                import_format=args.import_format,
            )
            if args.json:
                print(json.dumps(
                    [item.model_dump(mode="json") for item in capabilities],
                    ensure_ascii=False,
                    indent=2,
                ))
            else:
                for capability in capabilities:
                    print(
                        f"{capability.tool_id:<14} {capability.display_name} | "
                        f"{capability.integration_level} | "
                        f"domains: {', '.join(capability.domains)}"
                    )
                    print(f"    actions: {', '.join(capability.actions)}")
                    print(f"    APTT execution adapter: {capability.execution_adapter}")
        elif args.tools_action == "options":
            from vre.application.tool_profiles import ToolOptionProfileStore

            profile_store = ToolOptionProfileStore()
            registry = create_default_tool_registry()
            capabilities = (
                [registry.get(args.tool_id)]
                if args.tool_id else registry.list()
            )
            capabilities = [item for item in capabilities if item is not None]
            if args.tool_id and not capabilities:
                print(f"Unknown tool: {args.tool_id}", file=sys.stderr)
                raise SystemExit(2)
            payload = [
                {
                    "tool_id": item.tool_id,
                    "display_name": item.display_name,
                    "options": [option.model_dump(mode="json") for option in item.options],
                    "profile": profile_store.get_profile(item.tool_id),
                }
                for item in capabilities
            ]
            if args.json:
                print(json.dumps(payload, ensure_ascii=False, indent=2))
            else:
                for item in payload:
                    print(f"{item['tool_id']} · {item['display_name']}")
                    if not item["options"]:
                        print("    No native option schema declared.")
                    if item["profile"]:
                        print(
                            "    Saved profile: "
                            + json.dumps(item["profile"], ensure_ascii=False, sort_keys=True)
                        )
                    for option in item["options"]:
                        default = option["default"]
                        default_text = "none" if default is None else repr(default)
                        print(
                            f"    {option['flag']:<16} {option['key']} "
                            f"[{option['value_type']}; default={default_text}; "
                            f"impact={option['impact']}; privilege={option['privilege']}; "
                            f"{'required' if option['required'] else 'optional'}; "
                            f"range={option['minimum'] if option['minimum'] is not None else '−∞'}"
                            f"..{option['maximum'] if option['maximum'] is not None else '∞'}; "
                            f"scope={'required' if option['scope_required'] else 'not required'}; "
                            "approval="
                            f"{'required' if option['approval_required'] else 'not required'}]"

                        )
                        print(f"        {option['description']}")
                        if option["choices"]:
                            print(f"        choices: {', '.join(option['choices'])}")
                        if option["conflicts"]:
                            print(f"        conflicts: {', '.join(option['conflicts'])}")
        elif args.tools_action == "presets":
            from vre.application.tool_profiles import ToolOptionProfileStore

            store = ToolOptionProfileStore()
            action = args.tool_presets_action
            if action == "list":
                presets = store.list_named_presets(args.tool_id)
                if args.json:
                    print(json.dumps(presets, ensure_ascii=False, indent=2))
                elif not presets:
                    print("No named tool presets are saved.")
                elif args.tool_id:
                    for name, values in sorted(presets.items()):
                        print(f"{name}: {json.dumps(values, ensure_ascii=False, sort_keys=True)}")
                else:
                    for tool_id, entries in sorted(presets.items()):
                        for name, values in sorted(entries.items()):
                            print(
                                f"{tool_id}/{name}: "
                                f"{json.dumps(values, ensure_ascii=False, sort_keys=True)}"
                            )
            elif action in {"save", "use", "delete"}:
                registry = create_default_tool_registry()
                capability = registry.get(args.tool_id)
                if capability is None:
                    print(f"Unknown tool: {args.tool_id}", file=sys.stderr)
                    raise SystemExit(2)
                try:
                    if action == "save":
                        values = (
                            json.loads(args.options_json)
                            if args.options_json is not None
                            else store.get_profile(capability.tool_id)
                        )
                        if not isinstance(values, dict):
                            raise ValueError("Preset options must be a JSON object.")
                        saved = store.save_named_preset(capability, args.name, values)
                        result = {"tool_id": capability.tool_id, "name": args.name, "preset": saved}
                    elif action == "use":
                        active = store.activate_named_preset(capability, args.name)
                        result = {
                            "tool_id": capability.tool_id,
                            "name": args.name,
                            "profile": active,
                        }
                    else:
                        deleted = store.delete_named_preset(capability.tool_id, args.name)
                        result = {
                            "tool_id": capability.tool_id,
                            "name": args.name,
                            "deleted": deleted,
                        }
                except (OSError, ValueError, json.JSONDecodeError) as exc:
                    print(f"aptt tools presets {action}: {exc}", file=sys.stderr)
                    raise SystemExit(2) from exc
                if getattr(args, "json", False):
                    print(json.dumps(result, ensure_ascii=False, indent=2))
                else:
                    print(json.dumps(result, ensure_ascii=False, indent=2))
            else:
                print("Choose a presets action: list, save, use, or delete.", file=sys.stderr)
                raise SystemExit(2)
        elif args.tools_action == "configure":
            from vre.application.tool_profiles import ToolOptionProfileStore

            registry = create_default_tool_registry()
            capability = registry.get(args.tool_id)
            if capability is None:
                print(f"Unknown tool: {args.tool_id}", file=sys.stderr)
                raise SystemExit(2)
            if not capability.options:
                print(
                    f"No native option schema is declared for {capability.tool_id}.",
                    file=sys.stderr,
                )
                raise SystemExit(2)
            store = ToolOptionProfileStore()
            try:
                if args.options_json is not None:
                    values = json.loads(args.options_json)
                    if not isinstance(values, dict):
                        raise ValueError("Tool profile JSON must be an object.")
                else:
                    if not sys.stdin.isatty():
                        raise ValueError(
                            "Interactive configuration requires a TTY; "
                            "use --options-json for scripting."
                        )
                    values = store.validate(
                        capability, store.get_profile(capability.tool_id)
                    )
                    output = sys.stderr if args.json else sys.stdout
                    for option in capability.options:
                        current = values.get(option.key, option.default)
                        current_text = "unset" if current is None else str(current)
                        choices = (
                            f" Choices: {', '.join(option.choices)}."
                            if option.choices else ""
                        )
                        bounds = ""
                        if option.minimum is not None or option.maximum is not None:
                            bounds = (
                                f" Range: {option.minimum if option.minimum is not None else '−∞'}"
                                f"..{option.maximum if option.maximum is not None else '∞'}."
                            )
                        while True:
                            print(
                                f"{option.key} ({option.flag}) — {option.description}\n"
                                f"  Current/default: {current_text}.{choices}{bounds}\n"
                                "  Enter a value, blank to keep, or '-' to clear: ",
                                end="",
                                file=output,
                                flush=True,
                            )
                            raw = input().strip()
                            if not raw:
                                break
                            candidate = dict(values)
                            try:
                                if raw == "-":
                                    candidate.pop(option.key, None)
                                elif option.value_type == "boolean":
                                    normalized = raw.casefold()
                                    if normalized in {"true", "yes", "y", "1"}:
                                        candidate[option.key] = True
                                    elif normalized in {"false", "no", "n", "0"}:
                                        candidate[option.key] = False
                                    else:
                                        raise ValueError(
                                            f"{option.key} must be true or false."
                                        )
                                elif option.value_type == "integer":
                                    try:
                                        candidate[option.key] = int(raw, 10)
                                    except ValueError as exc:
                                        raise ValueError(
                                            f"{option.key} must be an integer."
                                        ) from exc
                                else:
                                    candidate[option.key] = raw
                                values = store.validate(capability, candidate)
                            except ValueError as exc:
                                print(
                                    f"  Invalid value: {exc} Try again or enter '-' to clear.",
                                    file=output,
                                )
                                continue
                            break
                saved = store.save_profile(capability, values)
            except (OSError, ValueError, json.JSONDecodeError) as exc:
                print(f"aptt tools configure: {exc}", file=sys.stderr)
                raise SystemExit(2) from exc
            result = {"tool_id": capability.tool_id, "profile": saved}
            if args.json:
                print(json.dumps(result, ensure_ascii=False, indent=2))
            else:
                print(f"Saved {capability.tool_id} option profile:")
                print(json.dumps(saved, ensure_ascii=False, indent=2))
        elif args.tools_action == "preview":
            from vre.tools.nmap import NmapAdapter

            options = {
                "profile": args.profile,
                "timing": args.timing,
            }
            for key in (
                "service_version", "default_scripts", "os_detection",
                "ports", "retries", "scripts", "host_timeout", "scan_delay",
                "max_rate", "source_port", "additional_args", "arp_discovery",
            ):
                value = getattr(args, key)
                if value is not None:
                    options[key] = value
            command = NmapAdapter().build_command(
                target=args.target, options=options
            )
            argv = [command.executable, *command.args]
            if args.json:
                print(json.dumps({"argv": argv}, ensure_ascii=False, indent=2))
            else:
                print(json.dumps(argv, ensure_ascii=False, indent=2))
        else:
            parser.parse_args(["tools", "--help"])
        return
    if args.command == "assets":
        try:
            if args.asset_action == "add":
                details = json.loads(args.details_json)
                if not isinstance(details, dict):
                    raise ValueError("Asset details must be a JSON object.")
                observed_at = (
                    datetime.fromisoformat(args.observed_at.replace("Z", "+00:00"))
                    if args.observed_at else None
                )
                asset, observation = add_asset_observation(
                    args.engagement_id,
                    args.asset_type,
                    args.value,
                    display_name=args.display_name,
                    source=args.source,
                    source_ref=args.source_ref,
                    confidence=args.confidence,
                    details=details,
                    observed_at=observed_at,
                    created_by=args.created_by,
                )
                print(json.dumps(
                    {
                        "asset": asset.model_dump(mode="json"),
                        "observation": observation.model_dump(mode="json"),
                    },
                    ensure_ascii=False,
                    indent=2,
                ))
            elif args.asset_action == "import-docker":
                if args.input == "-":
                    raw_inventory = _read_bounded_input(sys.stdin)
                    source_name = args.source_name or "stdin"
                else:
                    with Path(args.input).open(
                        "r", encoding="utf-8", newline=""
                    ) as inventory_stream:
                        raw_inventory = _read_bounded_input(inventory_stream)
                    source_name = args.source_name or args.input
                inventory = parse_docker_inspect_json(raw_inventory)
                imported = import_docker_inventory(
                    args.engagement_id,
                    inventory,
                    source_name=source_name,
                    created_by=args.created_by,
                )
                print(json.dumps(imported, ensure_ascii=False, indent=2))
            elif args.asset_action == "import-docker-images":
                if args.input == "-":
                    raw_inventory = _read_bounded_input(sys.stdin)
                    source_name = args.source_name or "stdin"
                else:
                    with Path(args.input).open(
                        "r", encoding="utf-8", newline=""
                    ) as inventory_stream:
                        raw_inventory = _read_bounded_input(inventory_stream)
                    source_name = args.source_name or args.input
                inventory = parse_docker_image_inspect_json(raw_inventory)
                imported = import_docker_image_inventory(
                    args.engagement_id,
                    inventory,
                    source_name=source_name,
                    created_by=args.created_by,
                )
                print(json.dumps(imported, ensure_ascii=False, indent=2))
            elif args.asset_action == "import-kubernetes":
                if args.input == "-":
                    raw_inventory = _read_bounded_input(sys.stdin)
                    source_name = args.source_name or "stdin"
                else:
                    with Path(args.input).open(
                        "r", encoding="utf-8", newline=""
                    ) as inventory_stream:
                        raw_inventory = _read_bounded_input(inventory_stream)
                    source_name = args.source_name or args.input
                inventory = parse_kubernetes_inventory_json(
                    raw_inventory,
                    cluster_id=args.cluster_id,
                    cluster_name=args.cluster_name,
                )
                analysis = summarize_kubernetes_privilege_analysis(inventory)
                imported = import_kubernetes_inventory(
                    args.engagement_id,
                    inventory,
                    source_name=source_name,
                    created_by=args.created_by,
                )
                imported["rbac_analysis"] = analysis
                print(json.dumps(imported, ensure_ascii=False, indent=2))
            elif args.asset_action == "analyze-kubernetes":
                snapshots = []
                raw_snapshots = []
                for input_path in (args.previous, args.current):
                    with Path(input_path).open(
                        "r", encoding="utf-8", newline=""
                    ) as inventory_stream:
                        raw_inventory = _read_bounded_input(inventory_stream)
                    raw_snapshots.append(raw_inventory)
                    snapshots.append(parse_kubernetes_inventory_json(
                        raw_inventory, cluster_id=args.cluster_id
                    ))
                with Path(args.audit_events).open(
                    "r", encoding="utf-8", newline=""
                ) as audit_stream:
                    raw_audit = _read_bounded_input(audit_stream)
                audit_events = parse_kubernetes_audit_events_json(raw_audit)
                previous_captured_at = datetime.fromisoformat(
                    args.previous_captured_at.replace("Z", "+00:00")
                )
                current_captured_at = datetime.fromisoformat(
                    args.current_captured_at.replace("Z", "+00:00")
                )
                result = analyze_kubernetes_assessment(
                    snapshots[0],
                    snapshots[1],
                    audit_events,
                    previous_captured_at=previous_captured_at,
                    current_captured_at=current_captured_at,
                )
                output = dict(result)
                output["analysis"] = result
                if args.engagement_id:
                    persisted = save_kubernetes_assessment_analysis(
                        args.engagement_id,
                        cluster_id=args.cluster_id,
                        previous_source_sha256=hashlib.sha256(
                            raw_snapshots[0].encode("utf-8")
                        ).hexdigest(),
                        current_source_sha256=hashlib.sha256(
                            raw_snapshots[1].encode("utf-8")
                        ).hexdigest(),
                        audit_source_sha256=hashlib.sha256(
                            raw_audit.encode("utf-8")
                        ).hexdigest(),
                        previous_source_size_bytes=len(raw_snapshots[0].encode("utf-8")),
                        current_source_size_bytes=len(raw_snapshots[1].encode("utf-8")),
                        audit_source_size_bytes=len(raw_audit.encode("utf-8")),
                        previous_captured_at=previous_captured_at,
                        current_captured_at=current_captured_at,
                        analyzer_version=KUBERNETES_ANALYZER_VERSION,
                        analysis=result,
                        created_by=args.created_by,
                    )
                    output["analysis_id"] = persisted["analysis_id"]
                    output["provenance"] = {
                        key: value for key, value in persisted.items() if key != "analysis"
                    }
                    output["engagement_id"] = args.engagement_id
                print(json.dumps(output, ensure_ascii=False, indent=2, default=str))
            elif args.asset_action == "list-kubernetes-analyses":
                records = list_kubernetes_assessment_analyses(
                    args.engagement_id, cluster_id=args.cluster_id, limit=args.limit
                )
                print(json.dumps(records, ensure_ascii=False, indent=2, default=str))
            elif args.asset_action == "show-kubernetes-analysis":
                record = get_kubernetes_assessment_analysis(
                    args.engagement_id, args.analysis_id
                )
                if record is None:
                    raise ValueError("Kubernetes assessment analysis not found.")
                print(json.dumps(record, ensure_ascii=False, indent=2, default=str))
            elif args.asset_action == "diff-kubernetes-templates":
                snapshots = []
                for input_path in (args.previous, args.current):
                    with Path(input_path).open(
                        "r", encoding="utf-8", newline=""
                    ) as inventory_stream:
                        raw_inventory = _read_bounded_input(inventory_stream)
                    snapshots.append(parse_kubernetes_inventory_json(
                        raw_inventory, cluster_id=args.cluster_id
                    ))
                changes = diff_kubernetes_workload_templates(
                    snapshots[0], snapshots[1]
                )
                if bool(args.previous_captured_at) != bool(args.current_captured_at):
                    raise ValueError(
                        "Both --previous-captured-at and --current-captured-at are required "
                        "when temporal runtime correlation is requested."
                    )
                result = {
                    "cluster_id": args.cluster_id,
                    "change_count": len(changes),
                    "changes": [change.__dict__ for change in changes],
                    "interpretation": (
                        "Snapshot differences only; not proof of actor, accepted "
                        "mutation, admission, reconciliation, or resulting runtime access."
                    ),
                }
                if args.previous_captured_at and args.current_captured_at:
                    previous_captured_at = datetime.fromisoformat(
                        args.previous_captured_at.replace("Z", "+00:00")
                    )
                    current_captured_at = datetime.fromisoformat(
                        args.current_captured_at.replace("Z", "+00:00")
                    )
                    correlations = correlate_kubernetes_workload_changes(
                        snapshots[0],
                        snapshots[1],
                        changes,
                        previous_captured_at=previous_captured_at,
                        current_captured_at=current_captured_at,
                    )
                    result["runtime_correlation_count"] = len(correlations)
                    result["runtime_correlations"] = [
                        item.__dict__ for item in correlations
                    ]
                    result["runtime_correlation_interpretation"] = (
                        "Pods are linked only through explicit controller owner UID chains. "
                        "Creation timestamps classify observation-window timing; they do "
                        "not establish that a workload change caused Pod creation. "
                        "resourceVersion is not a timestamp. No findings or Attack Graph "
                        "edges are created."
                    )
                if args.audit_events:
                    if not args.previous_captured_at or not args.current_captured_at:
                        raise ValueError(
                            "--audit-events requires both snapshot capture timestamps."
                        )
                    with Path(args.audit_events).open(
                        "r", encoding="utf-8", newline=""
                    ) as audit_stream:
                        raw_audit = _read_bounded_input(audit_stream)
                    audit_events = parse_kubernetes_audit_events_json(raw_audit)
                    audit_correlations = correlate_kubernetes_audit_events(
                        changes,
                        audit_events,
                        cluster_id=args.cluster_id,
                        previous_captured_at=datetime.fromisoformat(
                            args.previous_captured_at.replace("Z", "+00:00")
                        ),
                        current_captured_at=datetime.fromisoformat(
                            args.current_captured_at.replace("Z", "+00:00")
                        ),
                    )
                    result["audit_event_count"] = len(audit_events)
                    result["audit_correlation_count"] = len(audit_correlations)
                    result["audit_correlations"] = [
                        {
                            **item.__dict__,
                            "admission_webhooks": [
                                observation.__dict__
                                for observation in item.admission_webhooks
                            ],
                        }
                        for item in audit_correlations
                    ]
                    result["audit_correlation_interpretation"] = (
                        "Audit events are matched by API group/resource, namespace, name, "
                        "operation, and optional object UID. Only ResponseComplete and "
                        "2xx outcomes indicate a successful API response; a matching event "
                        "does not prove causation, admission/controller reconciliation, or "
                        "runtime access. Request/response bodies and source IPs are not "
                        "retained. No findings or Attack Graph edges are created."
                    )
                if args.audit_events:
                    runtime_with_audit = correlate_kubernetes_workload_changes(
                        snapshots[0],
                        snapshots[1],
                        changes,
                        previous_captured_at=datetime.fromisoformat(
                            args.previous_captured_at.replace("Z", "+00:00")
                        ),
                        current_captured_at=datetime.fromisoformat(
                            args.current_captured_at.replace("Z", "+00:00")
                        ),
                        audit_correlations=audit_correlations,
                    )
                    result["runtime_correlations"] = [
                        item.__dict__ for item in runtime_with_audit
                    ]
                    result["runtime_audit_correlation_interpretation"] = (
                        "Only exact workload UID matches with an in-window "
                        "ResponseComplete 2xx audit response are used for Pod sequence "
                        "comparison. A preceding response and later Pod creation are "
                        "temporally compatible, not proof of controller causation, webhook "
                        "effect on a particular field, or runtime access. No findings or "
                        "Attack Graph edges are created."
                    )
                    controller_chains = correlate_kubernetes_controller_audit_chains(
                        changes,
                        audit_correlations,
                        snapshots[0],
                        snapshots[1],
                        audit_events,
                        cluster_id=args.cluster_id,
                        previous_captured_at=datetime.fromisoformat(
                            args.previous_captured_at.replace("Z", "+00:00")
                        ),
                        current_captured_at=datetime.fromisoformat(
                            args.current_captured_at.replace("Z", "+00:00")
                        ),
                    )
                    result["controller_audit_chain_count"] = len(controller_chains)
                    result["controller_audit_chains"] = [
                        item.__dict__ for item in controller_chains
                    ]
                    result["controller_audit_chain_interpretation"] = (
                        "Controller chains are resolved only through exact ownerReference "
                        "UIDs and exact object UID audit events for ReplicaSet, Job, and Pod "
                        "creation. Audit usernames are descriptive actor metadata, not proof "
                        "that the actor is a Kubernetes controller. Missing events remain "
                        "gaps; temporal order is not causation. No findings or Attack Graph "
                        "edges are created."
                    )
                print(json.dumps(result, ensure_ascii=False, indent=2))
            elif args.asset_action == "list":
                engagement = get_engagement(args.engagement_id)
                if engagement is None:
                    raise ValueError(f"Unknown engagement: {args.engagement_id}")
                items = list_assets(args.engagement_id)
                print(json.dumps(
                    [
                        {
                            **item,
                            "asset": item["asset"].model_dump(mode="json"),
                        }
                        for item in items
                    ],
                    ensure_ascii=False,
                    indent=2,
                    default=str,
                ))
            elif args.asset_action == "show":
                item = get_asset(args.asset_id, args.engagement_id)
                if item is None:
                    raise ValueError("Asset not found in the selected engagement.")
                print(json.dumps(
                    {
                        **item,
                        "asset": item["asset"].model_dump(mode="json"),
                    },
                    ensure_ascii=False,
                    indent=2,
                    default=str,
                ))
            elif args.asset_action == "observations":
                if get_asset(args.asset_id, args.engagement_id) is None:
                    raise ValueError("Asset not found in the selected engagement.")
                print(json.dumps(
                    [
                        item.model_dump(mode="json")
                        for item in list_asset_observations(
                            args.asset_id, args.engagement_id
                        )
                    ],
                    ensure_ascii=False,
                    indent=2,
                ))
            elif args.asset_action == "link":
                evidence = json.loads(args.evidence_json)
                if not isinstance(evidence, dict):
                    raise ValueError("Relationship evidence must be a JSON object.")
                observed_at = (
                    datetime.fromisoformat(args.observed_at.replace("Z", "+00:00"))
                    if args.observed_at else None
                )
                relationship = add_asset_relationship(
                    args.engagement_id,
                    args.source_asset_id,
                    args.target_asset_id,
                    args.relationship_type,
                    source=args.source,
                    source_ref=args.source_ref,
                    confidence=args.confidence,
                    evidence=evidence,
                    observed_at=observed_at,
                    created_by=args.created_by,
                )
                print(json.dumps(
                    relationship.model_dump(mode="json"),
                    ensure_ascii=False,
                    indent=2,
                ))
            elif args.asset_action == "links":
                engagement = get_engagement(args.engagement_id)
                if engagement is None:
                    raise ValueError(f"Unknown engagement: {args.engagement_id}")
                if args.asset_id and get_asset(args.asset_id, args.engagement_id) is None:
                    raise ValueError("Asset not found in the selected engagement.")
                print(json.dumps(
                    [
                        item.model_dump(mode="json")
                        for item in list_asset_relationships(
                            args.engagement_id, asset_id=args.asset_id
                        )
                    ],
                    ensure_ascii=False,
                    indent=2,
                ))
            else:
                parser.parse_args(["assets", "--help"])
        except (OSError, UnicodeError, ScanParseError, ValueError, json.JSONDecodeError) as exc:
            print(f"aptt: {exc}", file=sys.stderr)
            raise SystemExit(2) from exc
        return
    if args.command == "campaign":
        from vre.application.context import WorkspaceContextService

        context_service = WorkspaceContextService(
            get_project=get_project,
            get_engagement=get_engagement,
        )
        if args.campaign_action == "list":
            campaigns = [
                {"project": project.name, "engagement": engagement}
                for project in list_projects()
                if project.status == "active"
                for engagement in list_engagements(project.project_id)
                if engagement.status == "active"
            ]
            if args.json:
                print(json.dumps(
                    [
                        {
                            "project": item["project"],
                            **item["engagement"].model_dump(mode="json"),
                        }
                        for item in campaigns
                    ],
                    ensure_ascii=False,
                    indent=2,
                ))
            elif not campaigns:
                print("No active campaigns. Start one with: aptt campaign start")
            else:
                for index, item in enumerate(campaigns, start=1):
                    engagement = item["engagement"]
                    print(
                        f"{index:2d}. {engagement.name}  "
                        f"[{item['project']}]  "
                        f"{engagement.assessment_profile}/"
                        f"{engagement.operating_mode}/"
                        f"{engagement.execution_impact_profile}"
                    )
            return

        if args.campaign_action == "open":
            campaigns = [
                (project, engagement)
                for project in list_projects()
                if project.status == "active"
                for engagement in list_engagements(project.project_id)
                if engagement.status == "active"
            ]
            if args.name:
                matches = [
                    pair for pair in campaigns
                    if pair[1].name.casefold() == args.name.casefold()
                ]
                if len(matches) != 1:
                    message = (
                        f"No active campaign named {args.name!r}."
                        if not matches else
                        f"Campaign name {args.name!r} is ambiguous; use interactive selection."
                    )
                    print(f"aptt campaign: {message}", file=sys.stderr)
                    raise SystemExit(2)
                project, engagement = matches[0]
            else:
                if not sys.stdin.isatty() and not os.environ.get("APTT_INTERACTIVE") == "1":
                    print(
                        "aptt campaign open requires a campaign name in non-interactive mode.",
                        file=sys.stderr,
                    )
                    raise SystemExit(2)
                if not campaigns:
                    print(
                        "No active campaigns. Start one with: aptt campaign start",
                        file=sys.stderr if args.json else sys.stdout,
                    )
                    return
                print(
                    "Select a campaign to resume:",
                    file=sys.stderr if args.json else sys.stdout,
                )
                for index, (project, engagement) in enumerate(campaigns, start=1):
                    print(
                        f"  [{index}] {engagement.name}  —  {project.name}",
                        file=sys.stderr if args.json else sys.stdout,
                    )
                try:
                    if args.json:
                        print("Campaign number (or q to cancel) [1]: ", end="", file=sys.stderr)
                        choice = input().strip()
                    else:
                        choice = input("Campaign number (or q to cancel) [1]: ").strip()
                except (EOFError, KeyboardInterrupt):
                    print("\nCampaign selection cancelled.")
                    return
                if choice.casefold() in {"q", "quit", "cancel"}:
                    print(
                        "Campaign selection cancelled.",
                        file=sys.stderr if args.json else sys.stdout,
                    )
                    return
                if not choice:
                    choice = "1"
                if not choice.isdigit() or not 1 <= int(choice) <= len(campaigns):
                    print("aptt campaign: invalid campaign selection.", file=sys.stderr)
                    raise SystemExit(2)
                project, engagement = campaigns[int(choice) - 1]
            try:
                selected = context_service.select(
                    str(project.project_id), str(engagement.engagement_id)
                )
            except (OSError, ValueError) as exc:
                print(f"aptt campaign: could not open campaign: {exc}", file=sys.stderr)
                raise SystemExit(2) from exc
            result = {
                "project": selected.project.name,
                "engagement": selected.engagement.model_dump(mode="json"),
                "context_saved": True,
            }
            if args.json:
                print(json.dumps(result, ensure_ascii=False, indent=2, default=str))
            else:
                print(
                    f"Campaign resumed: {selected.engagement.name}\n"
                    f"Project: {selected.project.name}\n"
                    "Workspace context saved. Use 'stage <stage_id>' or "
                    "'operations list' to continue."
                )
            return

        if args.campaign_action == "start":
            if not sys.stdin.isatty() and os.environ.get("APTT_INTERACTIVE") != "1":
                print(
                    "aptt campaign start is interactive; use the guided CLI Shell or TUI.",
                    file=sys.stderr,
                )
                raise SystemExit(2)
            def ask(prompt: str) -> str:
                if args.json:
                    print(prompt, end="", file=sys.stderr)
                    return input().strip()
                return input(prompt).strip()

            def note(message: str = "") -> None:
                print(message, file=sys.stderr if args.json else sys.stdout)

            try:
                note("APTT // NEW CAMPAIGN")
                name = ask("Campaign name: ")
                if not name:
                    note("Campaign setup cancelled: a name is required.")
                    return
                objective = ask("Objective (optional): ")
                projects = [
                    item for item in list_projects() if item.status == "active"
                ]
                project = None
                if projects:
                    note("Project:")
                    note("  [N] Create a new Project")
                    for index, item in enumerate(projects, start=1):
                        note(f"  [{index}] {item.name}")
                    selection = ask("Choose Project by number or name [N]: ")
                    if selection.isdigit() and 1 <= int(selection) <= len(projects):
                        project = projects[int(selection) - 1]
                    elif selection and selection.casefold() not in {"n", "new"}:
                        matches = [
                            item for item in projects
                            if item.name.casefold() == selection.casefold()
                        ]
                        if len(matches) == 1:
                            project = matches[0]
                        elif len(matches) > 1:
                            note(
                                "Campaign setup cancelled: Project name is ambiguous; "
                                "choose its list number."
                            )
                            return
                        else:
                            note("Campaign setup cancelled: invalid Project selection.")
                            return
                if project is None:
                    project_name = ask(
                        f"New Project name [{name}]: "
                    ) or name
                customize = ask(
                    "Customize profile/mode/scope/impact/entry stage? [y/N]: "
                ).casefold() in {"y", "yes"}
                profile = "black_box"
                mode = "manual"
                scope_mode = "scoped"
                impact = "passive"
                entry_point = "external_reconnaissance"
                if customize:
                    def choose(label, choices, default):
                        note(f"{label}:")
                        for index, value in enumerate(choices, start=1):
                            marker = " (default)" if value == default else ""
                            note(f"  [{index}] {value}{marker}")
                        answer = ask(f"Choose [default: {default}]: ")
                        if not answer:
                            return default
                        if answer.isdigit() and 1 <= int(answer) <= len(choices):
                            return choices[int(answer) - 1]
                        raise ValueError(f"Invalid {label} selection.")
                    profile = choose(
                        "Assessment profile",
                        ["black_box", "gray_box", "white_box", "hybrid"],
                        profile,
                    )
                    mode = choose(
                        "Operating mode", ["manual", "assisted", "automated"], mode
                    )
                    scope_mode = choose(
                        "Scope mode", ["scoped", "unscoped"], scope_mode
                    )
                    impact = choose(
                        "Execution impact",
                        ["passive", "low_impact", "active", "intrusive"],
                        impact,
                    )
                    entry_point = choose(
                        "Lifecycle entry point",
                        [
                            "engagement_setup", "external_reconnaissance",
                            "vulnerability_research", "poc_engineering",
                            "initial_access", "internal_reconnaissance",
                            "privilege_escalation_research", "persistence_research",
                            "post_exploitation_research",
                            "lateral_movement_pivot_research", "cleanup_recovery",
                            "reporting",
                        ],
                        entry_point,
                    )
            except (EOFError, KeyboardInterrupt):
                print("\nCampaign setup cancelled.")
                return
            except ValueError as exc:
                print(f"aptt campaign: {exc}", file=sys.stderr)
                raise SystemExit(2) from exc

            try:
                if project is None:
                    project = create_project(project_name)
                engagement = create_engagement(
                    project_id=str(project.project_id),
                    name=name,
                    objective=objective,
                    assessment_profile=profile,
                    operating_mode=mode,
                    scope_mode=scope_mode,
                    execution_impact_profile=impact,
                    lifecycle_entry_point=entry_point,
                )
                selected = context_service.select(
                    str(project.project_id), str(engagement.engagement_id)
                )
            except (OSError, ValueError) as exc:
                print(f"aptt campaign: could not create campaign: {exc}", file=sys.stderr)
                raise SystemExit(2) from exc
            result = {
                "project": selected.project.name,
                "engagement": selected.engagement.model_dump(mode="json"),
                "context_saved": True,
                "scope_notice": (
                    "Scope decisions are advisory audit metadata, not execution gates. "
                    "No target is implicitly legally authorized."
                ),
            }
            if args.json:
                print(json.dumps(result, ensure_ascii=False, indent=2, default=str))
            else:
                print(
                    f"Campaign created and selected: {selected.engagement.name}\n"
                    f"Project: {selected.project.name}\n"
                    f"Profile: {profile} · Mode: {mode} · Scope: {scope_mode} "
                    f"· Impact: {impact}\n"
                    f"Starting stage: {entry_point}\n"
                    "Workspace context saved. Scope decisions are advisory; "
                    "no target is implicitly authorized by APTT, and legal authorization "
                    "remains the operator's responsibility."
                )
            return

        parser.parse_args(["campaign", "--help"])
        return

    if args.command == "context":
        from vre.application.context import WorkspaceContextService

        service = WorkspaceContextService(
            get_project=get_project,
            get_engagement=get_engagement,
        )
        if args.context_action == "clear":
            service.clear()
            print("Active workspace context cleared.")
        elif args.context_action == "use":
            try:
                selected = service.select(args.project_id, args.engagement_id)
            except ValueError as exc:
                print(f"aptt: {exc}", file=sys.stderr)
                raise SystemExit(2) from exc
            print(
                f"Active Project: {selected.project.name}"
                + (
                    f" | Engagement: {selected.engagement.name}"
                    if selected.engagement else ""
                )
            )
        elif args.context_action == "show":
            try:
                selected = service.restore()
            except ValueError as exc:
                print(f"aptt: {exc}", file=sys.stderr)
                raise SystemExit(2) from exc
            if selected.notice:
                print(selected.notice)
            print(
                f"Project: {selected.project.name if selected.project else 'Not selected'}"
                f" | Engagement: "
                f"{selected.engagement.name if selected.engagement else 'Not selected'}"
            )
        else:
            parser.parse_args(["context", "--help"])
        return

    if args.command == "stages":
        from vre.application.context import WorkspaceContextService
        from vre.application.standalone import prepare_standalone_assessment_context

        stage_titles = {
            "engagement_setup": "Engagement Setup",
            "external_reconnaissance": "External Reconnaissance",
            "vulnerability_research": "Vulnerability Research",
            "poc_engineering": "PoC Engineering",
            "initial_access": "Initial Access",
            "internal_reconnaissance": "Internal Reconnaissance",
            "privilege_escalation_research": "Privilege Escalation Research",
            "persistence_research": "Persistence Research",
            "post_exploitation_research": "Post-Exploitation Research",
            "lateral_movement_pivot_research": "Lateral Movement & Pivot Research",
            "cleanup_recovery": "Cleanup & Recovery",
            "reporting": "Reporting",
        }
        if args.stage_action in {"progress", "history", "start", "complete", "skip"}:
            try:
                if args.engagement_id:
                    progress_engagement = get_engagement(args.engagement_id)
                else:
                    from vre.application.context import WorkspaceContextService

                    progress_engagement = WorkspaceContextService().restore().engagement
                if progress_engagement is None:
                    raise ValueError(
                        "Open or select an Engagement, or pass --engagement-id."
                    )
                engagement_id = str(progress_engagement.engagement_id)
                from vre.storage import (
                    list_engagement_stage_events,
                    list_engagement_stage_progress,
                    transition_engagement_stage,
                )
                if args.stage_action == "progress":
                    records = list_engagement_stage_progress(engagement_id)
                    payload = {
                        "engagement_id": engagement_id,
                        "active_stage_id": getattr(progress_engagement, "active_stage_id", None),
                        "stages": [item.model_dump(mode="json") for item in records],
                    }
                    if args.json:
                        print(json.dumps(payload, ensure_ascii=False, indent=2))
                    else:
                        print("CAMPAIGN STAGE PROGRESS")
                        print(f"Engagement: {progress_engagement.name} [{engagement_id}]")
                        if payload["active_stage_id"]:
                            print(f"Active stage: {payload['active_stage_id']}")
                        for item in records:
                            print(
                                f"{item.stage_id:<38} {item.status:<12} visits={item.visit_count}"
                            )
                    return
                if args.stage_action == "history":
                    events = list_engagement_stage_events(
                        engagement_id, args.stage_id
                    )
                    payload = [item.model_dump(mode="json") for item in events]
                    if args.json:
                        print(json.dumps(payload, ensure_ascii=False, indent=2))
                    else:
                        print("CAMPAIGN STAGE HISTORY")
                        for item in events:
                            previous_status = item.previous_status or "—"
                            print(
                                f"{item.created_at.isoformat()} · {item.stage_id} · "
                                f"{previous_status} → {item.new_status} · "
                                f"{item.event_type} · {item.actor}"
                                + (f" · {item.reason}" if item.reason else "")
                            )
                    return
                updated = transition_engagement_stage(
                    engagement_id, args.stage_id, args.stage_action,
                    actor=args.actor, reason=args.reason,
                )
                payload = updated.model_dump(mode="json")
                if args.json:
                    print(json.dumps(payload, ensure_ascii=False, indent=2))
                else:
                    print(
                        f"Stage {args.stage_id}: {updated.status} · "
                        f"visits={updated.visit_count}"
                    )
            except (OSError, RuntimeError, TypeError, ValueError) as exc:
                print(f"aptt stages: {exc}", file=sys.stderr)
                raise SystemExit(2) from exc
            return
        if args.stage_action == "list":
            stages = [
                {"stage_id": stage_id, "title": title}
                for stage_id, title in stage_titles.items()
            ]
            if args.json:
                print(json.dumps(stages, ensure_ascii=False, indent=2))
            else:
                for index, stage in enumerate(stages, start=1):
                    print(f"{index:02d}. {stage['title']}  [{stage['stage_id']}]")
            return
        if args.stage_action == "open":
            try:
                context_service = WorkspaceContextService()
                current = context_service.restore()
                prepared = prepare_standalone_assessment_context(
                    args.stage_id,
                    context_service=context_service,
                    active_project=current.project,
                    active_engagement=current.engagement,
                )
                project = prepared.project
                engagement = prepared.engagement
                notice = (
                    "Standalone context prepared. Campaigns remain optional; "
                    "this stage can be used independently. Manual execution and "
                    "low-impact defaults apply. Unscoped mode has no target allowlist "
                    "and is not authorization."
                )
                if engagement is not None and getattr(engagement, "status", "active") == "active":
                    selected_context = context_service.select_stage(args.stage_id)
                    engagement = selected_context.engagement
            except (OSError, RuntimeError, ValueError, TypeError) as exc:
                print(f"aptt stages: {exc}", file=sys.stderr)
                raise SystemExit(2) from exc
            result = {
                "stage_id": args.stage_id,
                "stage": stage_titles[args.stage_id],
                "project": project.name if project else None,
                "engagement": engagement.name if engagement else None,
                "engagement_id": engagement.engagement_id if engagement else None,
                "active_stage_id": (
                    getattr(engagement, "active_stage_id", None) if engagement else None
                ),
                "assessment_profile": (
                    engagement.assessment_profile if engagement else None
                ),
                "operating_mode": engagement.operating_mode if engagement else None,
                "scope_mode": engagement.scope_mode if engagement else None,
                "execution_impact_profile": (
                    engagement.execution_impact_profile if engagement else None
                ),
                "notice": notice,
            }
            if args.json:
                print(json.dumps(result, ensure_ascii=False, indent=2, default=str))
            else:
                print(f"APTT // {result['stage']}")
                print(f"Project: {result['project'] or 'Not selected'}")
                print(f"Assessment: {result['engagement'] or 'Not selected'}")
                if engagement is not None:
                    print(
                        f"Profile: {result['assessment_profile']} · "
                        f"Mode: {result['operating_mode']} · "
                        f"Impact: {result['execution_impact_profile']} · "
                        f"Scope: {result['scope_mode']}"
                    )
                print(result["notice"])
                if engagement is not None:
                    stage_operations = list_stage_operations(args.stage_id)
                    if stage_operations:
                        print("AVAILABLE OPERATIONS")
                        for item in stage_operations:
                            print(f"  • {item['title']}  [{item['operation_id']}]")
                            for prerequisite in item["prerequisites"]:
                                if prerequisite["kind"] == "input":
                                    print(
                                        f"      {prerequisite['key']}: "
                                        f"{prerequisite['description']}"
                                    )
                        print(
                            "Filter operations with: "
                            f"aptt operations list --stage {args.stage_id}"
                        )
                        print(
                            "Plan an operation using the active workspace context: "
                            "aptt operations plan --operation-id <operation>"
                        )
                    else:
                        print(
                            "No Core operation is registered for this stage yet. "
                            "Use the related workspace to review existing data."
                        )
            return
        parser.parse_args(["stages", "--help"])
        return
    if args.command == "projects":
        if args.project_action == "create":
            try:
                project = create_project(args.name, args.description)
            except ValueError as exc:
                print(f"aptt: {exc}", file=sys.stderr)
                raise SystemExit(2) from exc
            print(json.dumps(project.model_dump(mode="json"), ensure_ascii=False, indent=2))
        elif args.project_action == "list":
            print(json.dumps(
                [item.model_dump(mode="json") for item in list_projects()],
                ensure_ascii=False, indent=2,
            ))
        elif args.project_action == "show":
            project = get_project(args.project_id)
            if project is None:
                print(f"aptt: project {args.project_id!r} was not found", file=sys.stderr)
                raise SystemExit(2)
            print(json.dumps(project.model_dump(mode="json"), ensure_ascii=False, indent=2))
        elif args.project_action == "set-status":
            try:
                set_project_status(args.project_id, args.status)
            except ValueError as exc:
                print(f"aptt: {exc}", file=sys.stderr)
                raise SystemExit(2) from exc
            print(f"Project {args.project_id} status set to {args.status}.")
        else:
            parser.parse_args(["projects", "--help"])
        return
    if args.command == "engagements":
        if args.engagement_action == "create":
            try:
                scope = json.loads(args.scope_json) if args.scope_json else None
                if scope is not None and (
                    not isinstance(scope, dict)
                    or any(
                        not isinstance(key, str)
                        or not isinstance(value, list)
                        or any(not isinstance(entry, str) for entry in value)
                        for key, value in scope.items()
                    )
                ):
                    raise ValueError(
                        "scope JSON must be an object with string keys and string-list values"
                    )
                stealth_strategy = json.loads(args.stealth_strategy_json)
                if not isinstance(stealth_strategy, dict):
                    raise ValueError("--stealth-strategy-json must contain a JSON object.")
                engagement = create_engagement(
                    project_id=args.project_id,
                    name=args.name,
                    objective=args.objective,
                    assessment_profile=args.profile,
                    operating_mode=args.mode,
                    scope_mode=args.scope_mode,
                    execution_impact_profile=args.impact_profile,
                    stealth_strategy=stealth_strategy,
                    lifecycle_entry_point=args.lifecycle_entry_point,
                    scope=scope,
                )
            except (ValueError, json.JSONDecodeError) as exc:
                print(f"aptt: {exc}", file=sys.stderr)
                raise SystemExit(2) from exc
            print(json.dumps(
                engagement.model_dump(mode="json"), ensure_ascii=False, indent=2
            ))
        elif args.engagement_action == "list":
            print(json.dumps(
                [
                    item.model_dump(mode="json")
                    for item in list_engagements(args.project_id)
                ],
                ensure_ascii=False, indent=2,
            ))
        elif args.engagement_action == "report":
            from vre.core.engagement_report import build_engagement_report
            from vre.storage import (
                get_engagement_attack_graph_projection,
                list_engagement_evidence_records,
            )
            try:
                engagement = get_engagement(args.engagement_id)
                if engagement is None:
                    raise ValueError(f"Unknown engagement: {args.engagement_id}")
                if not 1 <= args.graph_limit <= 1000:
                    raise ValueError("Engagement report graph limit must be 1..1000.")
                scan_reports = [
                    report for item in list_reports(200, args.engagement_id)
                    if (report := get_report(int(item["id"]))) is not None
                ]
                report = build_engagement_report(
                    engagement,
                    scan_reports=scan_reports,
                    findings=get_engagement_findings(args.engagement_id),
                    recommendations=get_engagement_recommendations(args.engagement_id),
                    graph=get_engagement_attack_graph_projection(
                        args.engagement_id, limit=args.graph_limit
                    ),
                    finding_evidence=list_engagement_evidence_records(
                        args.engagement_id, subject_kind="finding", limit=None
                    ),
                )
            except ValueError as exc:
                print(f"aptt engagements report: {exc}", file=sys.stderr)
                raise SystemExit(2) from exc
            print(json.dumps(report, ensure_ascii=False, indent=2))
        elif args.engagement_action == "show":
            engagement = get_engagement(args.engagement_id)
            if engagement is None:
                print(
                    f"aptt: engagement {args.engagement_id!r} was not found",
                    file=sys.stderr,
                )
                raise SystemExit(2)
            print(json.dumps(
                engagement.model_dump(mode="json"), ensure_ascii=False, indent=2
            ))
        elif args.engagement_action == "set-stealth-strategy":
            try:
                strategy = json.loads(args.strategy_json)
                if not isinstance(strategy, dict):
                    raise ValueError("--strategy-json must contain a JSON object.")
                engagement = update_engagement_stealth_strategy(
                    args.engagement_id,
                    strategy,
                    expected_version=args.expected_version,
                    actor=args.actor,
                    change_reason=args.reason,
                )
            except (ValueError, json.JSONDecodeError) as exc:
                print(f"aptt: {exc}", file=sys.stderr)
                raise SystemExit(2) from exc
            print(json.dumps(engagement.model_dump(mode="json"), ensure_ascii=False, indent=2))
        elif args.engagement_action == "stealth-history":
            print(json.dumps(
                [
                    item.model_dump(mode="json")
                    for item in list_engagement_stealth_strategy_events(args.engagement_id)
                ],
                ensure_ascii=False,
                indent=2,
            ))
        elif args.engagement_action == "set-status":
            try:
                set_engagement_status(args.engagement_id, args.status)
            except ValueError as exc:
                print(f"aptt: {exc}", file=sys.stderr)
                raise SystemExit(2) from exc
            print(f"Engagement {args.engagement_id} status set to {args.status}.")
        else:
            parser.parse_args(["engagements", "--help"])
        return
    if args.command == "paths":
        from vre.storage import (
            create_attack_path_claim,
            evaluate_engagement_attack_path,
            get_engagement_attack_path_claim,
            list_engagement_attack_path_claims,
        )

        try:
            if args.path_action == "create":
                claim = create_attack_path_claim(
                    args.engagement_id,
                    source_asset_id=args.source_asset_id,
                    terminal_asset_id=args.terminal_asset_id,
                    relationship_ids=args.relationship_id,
                    impact_objective=args.impact_objective,
                    created_by=args.created_by,
                )
                result = claim.model_dump(mode="json")
            elif args.path_action == "list":
                if get_engagement(args.engagement_id) is None:
                    raise ValueError(f"Unknown engagement: {args.engagement_id}")
                result = [
                    item.model_dump(mode="json")
                    for item in list_engagement_attack_path_claims(args.engagement_id)
                ]
            elif args.path_action == "show":
                claim = get_engagement_attack_path_claim(
                    args.engagement_id, args.claim_id
                )
                if claim is None:
                    raise ValueError(f"Unknown Attack Path Claim: {args.claim_id}")
                result = claim.model_dump(mode="json")
            elif args.path_action == "evaluate":
                result = evaluate_engagement_attack_path(
                    args.engagement_id, args.claim_id
                ).model_dump(mode="json")
            else:
                parser.parse_args(["paths", "--help"])
                return
        except ValueError as exc:
            print(f"aptt paths: {exc}", file=sys.stderr)
            raise SystemExit(2) from exc
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return
    if args.command == "graph":
        from vre.storage import get_engagement_attack_graph_projection

        if args.graph_action != "show":
            parser.parse_args(["graph", "--help"])
            return
        try:
            projection = get_engagement_attack_graph_projection(
                args.engagement_id, limit=args.limit
            )
        except ValueError as exc:
            print(f"aptt graph: {exc}", file=sys.stderr)
            raise SystemExit(2) from exc
        print(json.dumps(projection.model_dump(mode="json"), ensure_ascii=False, indent=2))
        return
    if args.command == "discovery":
        if args.discovery_action not in {"show", "refresh", "history", "diff"}:
            parser.parse_args(["discovery", "--help"])
            return
        engagement_id = args.engagement_id
        if not engagement_id:
            try:
                from vre.application.context import WorkspaceContextService

                active = WorkspaceContextService().restore().engagement
                engagement_id = (
                    str(active.engagement_id) if active is not None else None
                )
            except (OSError, RuntimeError, TypeError, ValueError):
                engagement_id = None
        if not engagement_id:
            print(
                "aptt discovery: open or select an Engagement, or pass --engagement-id.",
                file=sys.stderr,
            )
            raise SystemExit(2)
        if args.discovery_action == "diff":
            from vre.core.discovery_diff import build_campaign_discovery_diff
            from vre.storage import get_campaign_discovery_snapshot_by_revision

            if (
                args.from_revision < 1
                or args.to_revision < 1
                or args.from_revision == args.to_revision
            ):
                print(
                    "aptt discovery: diff requires two distinct positive revisions.",
                    file=sys.stderr,
                )
                raise SystemExit(2)
            before = get_campaign_discovery_snapshot_by_revision(
                engagement_id, args.from_revision
            )
            after = get_campaign_discovery_snapshot_by_revision(
                engagement_id, args.to_revision
            )
            if before is None or after is None:
                print("aptt discovery: requested revision was not found.", file=sys.stderr)
                raise SystemExit(2)
            try:
                diff = build_campaign_discovery_diff(
                    before["snapshot"], after["snapshot"]
                )
            except ValueError as exc:
                print(f"aptt discovery: {exc}", file=sys.stderr)
                raise SystemExit(2) from exc
            result = {
                "from_revision": args.from_revision,
                "to_revision": args.to_revision,
                **diff,
            }
            if args.json:
                print(json.dumps(result, ensure_ascii=False, indent=2))
            else:
                print(
                    f"DISCOVERY DIFF // r{args.from_revision} → "
                    f"r{args.to_revision} · {diff['change_count']} changes"
                )
                for name, section in diff["sections"].items():
                    print(
                        f"  {name}: +{section['added_count']} "
                        f"-{section['removed_count']} ~{section['changed_count']}"
                    )
                print("No Task was created or executed.")
            return
        if args.discovery_action == "history":
            if not 1 <= args.limit <= 200:
                print("aptt discovery: history limit must be 1..200.", file=sys.stderr)
                raise SystemExit(2)
            from vre.storage import list_campaign_discovery_snapshots

            history = list_campaign_discovery_snapshots(
                engagement_id, limit=args.limit
            )
            if args.json:
                print(json.dumps(history, ensure_ascii=False, indent=2))
            else:
                print(f"DISCOVERY HISTORY // {len(history)} REVISIONS")
                for item in history:
                    print(
                        f"  r{item['revision']} · {item['snapshot_id']} · "
                        f"{item['created_at']} · {item['snapshot_sha256'][:12]}"
                    )
            return
        if args.discovery_action == "refresh":
            from vre.core.discovery_service import (
                refresh_campaign_discovery_snapshot,
            )

            try:
                persisted = refresh_campaign_discovery_snapshot(
                    engagement_id, actor="operator"
                )
            except (OSError, RuntimeError, TypeError, ValueError) as exc:
                print(f"aptt discovery: {exc}", file=sys.stderr)
                raise SystemExit(2) from exc
            if args.json:
                print(json.dumps(persisted, ensure_ascii=False, indent=2))
            else:
                summary = persisted.get("summary", {})
                print(
                    "DISCOVERY SNAPSHOT SAVED // "
                    f"r{persisted['revision']} · {persisted['snapshot_id']}"
                )
                print(
                    f"Assets: {summary.get('asset_count', 0)} · "
                    f"Coverage gaps: {summary.get('coverage_gap_count', 0)} · "
                    f"Next actions: "
                    f"{summary.get('asset_operation_candidate_count', 0)}"
                )
                if persisted.get("duplicate"):
                    print("No changes detected; latest immutable revision was reused.")
                print("No Task was created or executed.")
            return
        engagement = get_engagement(engagement_id)
        if engagement is None:
            print(f"aptt discovery: Engagement {engagement_id!r} was not found.", file=sys.stderr)
            raise SystemExit(2)
        try:
            from vre.core.campaign_discovery import (
                build_campaign_discovery_snapshot,
                current_worker_feedback_events,
            )
            from vre.storage import (
                get_latest_campaign_discovery_snapshot,
                list_engagement_stage_progress,
            )

            persisted = get_latest_campaign_discovery_snapshot(engagement_id)
            if persisted is not None:
                snapshot = persisted["snapshot"]
            else:
                refresh_events = list_all_engagement_core_operation_refreshes(engagement_id)
                snapshot = build_campaign_discovery_snapshot(
                    engagement=engagement.model_dump(mode="python"),
                    assets=list_assets(engagement_id),
                    observations=list_engagement_asset_observations(engagement_id),
                    relationships=list_asset_relationships(engagement_id),
                    verified_evidence=resolve_core_task_artifact_evidence(engagement_id),
                    worker_feedback_events=current_worker_feedback_events(
                        engagement_id=engagement_id,
                        events=refresh_events,
                    ),
                    core_operation_handoffs=list_all_engagement_core_operation_handoffs(
                        engagement_id
                    ),
                    stage_progress=list_engagement_stage_progress(engagement_id),
                )
        except (OSError, RuntimeError, TypeError, ValueError) as exc:
            print(f"aptt discovery: {exc}", file=sys.stderr)
            raise SystemExit(2) from exc
        if args.json:
            print(json.dumps(snapshot, ensure_ascii=False, indent=2))
            return
        summary = snapshot["summary"]
        print("CAMPAIGN DISCOVERY // READ-ONLY SNAPSHOT")
        print(
            f"Assets: {summary['asset_count']} · "
            f"Classified: {summary['classified_asset_count']} · "
            f"Coverage gaps: {summary['coverage_gap_count']}"
        )
        print(
            f"Relationships: {summary['confirmed_relationship_count']} confirmed · "
            f"{summary['hypothesis_relationship_count']} hypotheses"
        )
        print(
            f"Stages: {summary['completed_stage_count']}/{summary['stage_count']} "
            f"completed · {summary['in_progress_stage_count']} in progress · "
            f"{summary['skipped_stage_count']} skipped"
        )
        print("ASSET COVERAGE")
        for item in snapshot["coverage"]:
            state = "gap" if item["gap_id"] else item["status"]
            print(
                f"  {item['asset_type']} · {item['asset_id'][:8]} · "
                f"{item['domain'] or 'unknown'} · {state}"
            )
            for missing in item["missing_evidence"]:
                print(f"    Missing: {missing}")
        print("NEXT OPERATION CANDIDATES")
        import shlex

        for item in snapshot["next_actions"]:
            print(
                f"  {item['phase']} · {item['title']} · "
                f"{item['asset_id'][:8]} ({item.get('asset_value') or 'unknown'}) · "
                f"{item['operation_id']}"
            )
            print(f"    Reason: {item['reason']}")
            if item.get("operator_evidence_only") is True:
                print("    Workflow: operator-supplied evidence only (no adapter execution)")
            if item.get("summary"):
                print(f"    Operation: {item['summary']}")
            print(f"    Planner: {item.get('planner_status', 'not_evaluated')}")
            for requirement in item.get("required_inputs", []):
                key = str(requirement.get("key") or "")
                value = item.get("inputs", {}).get(key)
                state = f"prefilled: {value}" if value else "operator input required"
                print(
                    f"    Input {key}: {state} — "
                    f"{requirement.get('description', '')}"
                )
            for requirement in item.get("required_evidence", []):
                print(
                    f"    Evidence {requirement.get('key')}: "
                    f"{requirement.get('description', '')}"
                )
            for missing in item.get("missing_prerequisites", []):
                key = missing.get("key", missing) if isinstance(missing, dict) else missing
                print(f"    Missing prerequisite: {key}")
            expected = item.get("expected_evidence", [])
            if expected:
                print("    Expected Evidence: " + ", ".join(map(str, expected)))
            entry_point = item.get("inputs", {}).get("entry_point") or (
                item.get("matched_entry_points", [""])[0]
                if item.get("matched_entry_points") else ""
            )
            command = [
                "operations", "plan",
                "--engagement-id", engagement_id,
                "--operation-id", str(item["operation_id"]),
                "--entry-point", str(entry_point),
                "--inputs-json",
                json.dumps(item.get("inputs", {}), ensure_ascii=False, separators=(",", ":")),
            ]
            print("    Shell: " + shlex.join(command))
            print("    CLI: aptt " + shlex.join(command))
        feedback_candidates = snapshot["worker_feedback_candidates"]
        print(f"WORKER FEEDBACK FOLLOW-UP CANDIDATES ({len(feedback_candidates)})")
        for item in feedback_candidates:
            print(
                f"  {item['phase']} · {item['title']} · "
                f"{item['operation_id']} · {item.get('planner_status', 'not_evaluated')}"
            )
            source = item.get("worker_feedback", {})
            if isinstance(source, dict):
                print(
                    f"    Source Task: {source.get('source_task_id')} "
                    f"· attempt {source.get('source_attempt')}"
                )
            handoff = item.get("handoff")
            if isinstance(handoff, dict):
                print(
                    f"    Handoff: Task {handoff.get('task_id')} "
                    f"· {handoff.get('task_status')} · {handoff.get('tool_id')} "
                    f"· artifacts={handoff.get('artifact_count')}"
                )
            else:
                print("    Handoff: not created")
            for missing in item.get("missing_prerequisites", []):
                key = missing.get("key", missing) if isinstance(missing, dict) else missing
                print(f"    Missing prerequisite: {key}")
            entry_point = item.get("inputs", {}).get("entry_point") or ""
            command = [
                "operations", "plan",
                "--engagement-id", engagement_id,
                "--operation-id", str(item["operation_id"]),
                "--entry-point", str(entry_point),
                "--inputs-json",
                json.dumps(item.get("inputs", {}), ensure_ascii=False, separators=(",", ":")),
            ]
            if isinstance(source, dict) and source.get("candidate_key"):
                command.extend([
                    "--source-task-id", str(source["source_task_id"]),
                    "--source-attempt", str(source["source_attempt"]),
                    "--candidate-key", str(source["candidate_key"]),
                ])
            print("    Shell: " + shlex.join(command))
            print("    CLI: aptt " + shlex.join(command))
        planner = snapshot["campaign_operation_candidates"]
        planner_summary = planner["summary"]
        print(
            "CAMPAIGN PLANNER: "
            f"{planner_summary['operation_count']} operations · "
            f"{planner_summary['ready_count']} ready for analysis"
        )
        for item in planner["candidates"]:
            missing = item.get("missing_prerequisites", [])
            suffix = (
                " · needs " + ", ".join(
                    str(value.get("key", value))
                    if isinstance(value, dict) else str(value)
                    for value in missing[:3]
                )
                if missing else ""
            )
            print(
                f"  {item['phase']} · {item['operation_id']}: "
                f"{item['status']}{suffix}"
            )
        print("No Task was created or executed.")
        return
    if args.command == "evidence":
        from vre.storage import (
            append_evidence_record,
            list_engagement_evidence_records,
        )

        try:
            if args.evidence_action == "add":
                context = json.loads(args.context_json)
                if not isinstance(context, dict):
                    raise ValueError("--context-json must contain a JSON object.")
                observed_at = (
                    datetime.fromisoformat(args.observed_at.replace("Z", "+00:00"))
                    if args.observed_at else None
                )
                record = append_evidence_record(
                    args.engagement_id,
                    subject_kind=args.subject_kind,
                    subject_id=args.subject_id,
                    evidence_kind=args.evidence_kind,
                    outcome=args.outcome,
                    source=args.source,
                    actor=args.actor,
                    source_version=args.source_version,
                    task_id=args.task_id,
                    source_ref=args.source_ref,
                    artifact_id=args.artifact_id,
                    artifact_sha256=args.artifact_sha256,
                    observed_at=observed_at,
                    context=context,
                    supersedes_id=args.supersedes_id,
                )
                result = record.model_dump(mode="json")
            elif args.evidence_action == "list":
                if get_engagement(args.engagement_id) is None:
                    raise ValueError(f"Unknown engagement: {args.engagement_id}")
                records = list_engagement_evidence_records(
                    args.engagement_id,
                    subject_kind=args.subject_kind,
                    subject_id=args.subject_id,
                    limit=args.limit,
                )
                result = [item.model_dump(mode="json") for item in records]
            else:
                parser.parse_args(["evidence", "--help"])
                return
        except (ValueError, json.JSONDecodeError) as exc:
            print(f"aptt evidence: {exc}", file=sys.stderr)
            raise SystemExit(2) from exc
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return
    if args.command == "tasks":
        try:
            if args.task_action == "create":
                input_data = json.loads(args.input_json)
                if not isinstance(input_data, dict):
                    raise ValueError("--input-json must contain a JSON object.")
                task = create_task(
                    engagement_id=args.engagement_id,
                    task_type=args.task_type,
                    target=args.target,
                    action=ScopeAction(args.action),
                    tool_id=args.tool_id,
                    idempotency_key=args.idempotency_key,
                    created_by=args.created_by,
                    input_data=input_data,
                    approval_required=args.approval_required,
                    third_party=(
                        True if args.third_party == "yes"
                        else False if args.third_party == "no"
                        else None
                    ),
                )
                print(json.dumps(task.model_dump(mode="json"), ensure_ascii=False, indent=2))
            elif args.task_action == "dependencies":
                if args.depends_on_task_ids:
                    dependencies = add_task_dependencies(
                        args.task_id, args.depends_on_task_ids, actor=args.actor
                    )
                else:
                    dependencies = list_task_dependencies(args.task_id)
                print(json.dumps(
                    {"task_id": args.task_id, "dependencies": dependencies,
                     "ready": all(item["satisfied"] for item in dependencies),
                     "failed_prerequisites": [item["task_id"] for item in dependencies
                                              if item["terminal_failure"]]},
                    ensure_ascii=False, indent=2, default=str
                ))
            elif args.task_action == "graph":
                print(json.dumps(
                    get_engagement_task_dependency_graph(args.engagement_id),
                    ensure_ascii=False, indent=2, default=str
                ))
            elif args.task_action == "queue":
                if get_engagement(args.engagement_id) is None:
                    raise ValueError(f"Unknown engagement: {args.engagement_id}")
                print(json.dumps(
                    get_task_queue_overview(args.engagement_id),
                    ensure_ascii=False,
                    indent=2,
                    default=str,
                ))
            elif args.task_action == "list":
                tasks_found = list_tasks(
                    args.engagement_id,
                    status=TaskStatus(args.status) if args.status else None,
                )
                print(json.dumps(
                    [item.model_dump(mode="json") for item in tasks_found],
                    ensure_ascii=False,
                    indent=2,
                ))
            elif args.task_action == "show":
                task = get_task(args.task_id)
                if task is None:
                    raise ValueError(f"Unknown task: {args.task_id}")
                print(json.dumps(task.model_dump(mode="json"), ensure_ascii=False, indent=2))
            elif args.task_action == "transition":
                result = json.loads(args.result_json) if args.result_json else None
                if result is not None and not isinstance(result, dict):
                    raise ValueError("--result-json must contain a JSON object.")
                task = transition_task_record(
                    args.task_id,
                    TaskAction(args.action),
                    actor=args.actor,
                    result=result,
                    error=args.error,
                    retry_acknowledged=args.acknowledge_uncertain,
                    retry_reason=args.retry_reason,
                )
                print(json.dumps(task.model_dump(mode="json"), ensure_ascii=False, indent=2))
            elif args.task_action == "attempts":
                task = get_task(args.task_id)
                if task is None:
                    raise ValueError(f"Unknown task: {args.task_id}")
                history = build_task_attempt_history(
                    task=task,
                    events=list_task_events(args.task_id, limit=1000),
                    artifacts=list_task_artifacts(args.task_id),
                )
                print(json.dumps(history, ensure_ascii=False, indent=2, default=str))
            elif args.task_action == "events":
                if get_task(args.task_id) is None:
                    raise ValueError(f"Unknown task: {args.task_id}")
                events = list_task_events(args.task_id)
                print(json.dumps(
                    [item.model_dump(mode="json") for item in events],
                    ensure_ascii=False,
                    indent=2,
                ))
            elif args.task_action == "artifacts":
                if get_task(args.task_id) is None:
                    raise ValueError(f"Unknown task: {args.task_id}")
                if args.artifact_id:
                    if not args.output:
                        raise ValueError("--output is required with --download.")
                    artifact = get_task_artifact(args.task_id, args.artifact_id)
                    if artifact is None:
                        raise ValueError(f"Unknown task artifact: {args.artifact_id}")
                    output_path = Path(args.output).expanduser()
                    if output_path.exists() and not args.overwrite:
                        raise ValueError(
                            f"Output file already exists: {output_path}; use --overwrite."
                        )
                    output_path.parent.mkdir(parents=True, exist_ok=True)
                    output_path.write_bytes(artifact["content"])
                    print(json.dumps(
                        {
                            "path": str(output_path),
                            "artifact_id": artifact["artifact_id"],
                            "sha256": artifact["sha256"],
                            "size_bytes": artifact["size_bytes"],
                        },
                        ensure_ascii=False,
                        indent=2,
                    ))
                else:
                    if args.output or args.overwrite:
                        raise ValueError("--output and --overwrite require --download.")
                    print(json.dumps(
                        list_task_artifacts(args.task_id),
                        ensure_ascii=False,
                        indent=2,
                        default=str,
                    ))
            else:
                parser.parse_args(["tasks", "--help"])
        except (ValueError, json.JSONDecodeError) as exc:
            print(f"aptt: {exc}", file=sys.stderr)
            raise SystemExit(2) from exc
        return
    if args.command == "scope":
        try:
            if args.scope_action == "set":
                payload = json.loads(
                    Path(args.policy_json).read_text(encoding="utf-8")
                )
                if not isinstance(payload, dict):
                    raise ValueError("Scope policy JSON must contain an object.")
                history = list_scope_policy_history(args.engagement_id)
                policy = ScopePolicy.model_validate(
                    {
                        **payload,
                        "engagement_id": args.engagement_id,
                        "version": history[-1]["version"] + 1 if history else 1,
                    }
                )
                save_scope_policy(
                    policy,
                    created_by=args.created_by,
                    change_reason=args.reason,
                )
                print(json.dumps(policy.model_dump(mode="json"), ensure_ascii=False, indent=2))
            elif args.scope_action == "show":
                policy = get_scope_policy(args.engagement_id)
                if policy is None:
                    raise ValueError("No scope policy is configured for this engagement.")
                print(json.dumps(policy.model_dump(mode="json"), ensure_ascii=False, indent=2))
            elif args.scope_action == "history":
                history = list_scope_policy_history(args.engagement_id)
                print(json.dumps(
                    [
                        {
                            **{key: value for key, value in item.items() if key != "policy"},
                            "policy": item["policy"].model_dump(mode="json"),
                        }
                        for item in history
                    ],
                    ensure_ascii=False,
                    indent=2,
                    default=str,
                ))
            elif args.scope_action == "evaluate":
                third_party = (
                    True if args.third_party == "yes"
                    else False if args.third_party == "no"
                    else None
                )
                request = ScopeRequest(
                    engagement_id=args.engagement_id,
                    target=args.target,
                    action=args.action,
                    port=args.port,
                    protocol=args.protocol,
                    third_party=third_party,
                )
                decision = record_scope_decision(
                    request,
                    created_by=args.created_by,
                    task_id=args.task_id,
                )
                print(json.dumps(
                    decision.model_dump(mode="json"),
                    ensure_ascii=False,
                    indent=2,
                ))
                # Scope results are advisory; the exit status never gates execution.
            elif args.scope_action == "decisions":
                decisions = list_scope_decisions(
                    args.engagement_id,
                    task_id=args.task_id,
                    limit=args.limit,
                )
                print(json.dumps(
                    [
                        {
                            **{
                                key: value
                                for key, value in item.items()
                                if key not in {"request", "decision"}
                            },
                            "request": item["request"].model_dump(mode="json"),
                            "decision": item["decision"].model_dump(mode="json"),
                        }
                        for item in decisions
                    ],
                    ensure_ascii=False,
                    indent=2,
                    default=str,
                ))
            else:
                parser.parse_args(["scope", "--help"])
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"aptt: {exc}", file=sys.stderr)
            return_code = 2
            raise SystemExit(return_code) from exc
        return
    if args.command == "serve":
        uvicorn.run(
            "vre.api.app:app",
            host=args.host,
            port=args.port,
            log_level=args.log_level.lower(),
        )
        return
    parser.print_help()
    return


if __name__ == "__main__":
    run()
