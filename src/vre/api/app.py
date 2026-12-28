"""FastAPI application."""

import asyncio
import hashlib
import hmac
import ipaddress
import json
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from urllib.parse import quote

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from starlette.responses import Response, StreamingResponse

from vre import __version__
from vre.api.schemas import (
    AnalyzeRequest,
    AnalyzeResponse,
    AssetCreateRequest,
    AssetRelationshipCreateRequest,
    AttackPathClaimCreateRequest,
    CoreOperationBatchHandoffRequest,
    CoreOperationDagRequest,
    CoreOperationPlanRequest,
    CoreOperationTaskHandoffRequest,
    CoreTaskArtifactReviewRequest,
    CweHypothesisCreateRequest,
    CweHypothesisUpdateRequest,
    DiagnosticPoCGenerateRequest,
    DockerInventoryImportRequest,
    EngagementCreateRequest,
    EngagementStatusUpdate,
    EngagementStealthStrategyUpdate,
    EvidenceGapArtifactAttach,
    EvidenceGapStatusUpdate,
    EvidenceRecordCreateRequest,
    FindingDiagnosticPoCGenerateRequest,
    FindingExploitPoCGenerateRequest,
    FindingStatusUpdate,
    FindingVulnerabilityPoCTemplateRequest,
    KubernetesAssessmentAnalysisRequest,
    KubernetesInventoryImportRequest,
    PoCContextRequest,
    PoCCreateRequest,
    PoCExecutionResultRequest,
    PoCExecutionRunRequest,
    PoCExecutionStartRequest,
    PoCPublicSourceImportRequest,
    PoCPublicSourceInspectRequest,
    PoCPublicSourceSearchRequest,
    PoCRevisionCreateRequest,
    PoCSourceApplicabilityRequest,
    ProjectCreateRequest,
    ProjectStatusUpdate,
    RecommendationStatusUpdate,
    ScopeEvaluationRequest,
    ScopePolicyCreateRequest,
    TaskCreateRequest,
    TaskDependencyRequest,
    TaskTransitionRequest,
    ToolPresetSaveRequest,
    ToolProfileUpdateRequest,
)
from vre.application.tool_profiles import ToolOptionProfileStore
from vre.comparison import compare_reports
from vre.config import settings
from vre.core.campaign_discovery import resolve_worker_feedback_candidate
from vre.core.discovery_diff import build_campaign_discovery_diff
from vre.core.discovery_service import refresh_campaign_discovery_snapshot
from vre.core.engagement_report import build_engagement_report
from vre.core.evidence_resolver import resolve_core_evidence_sources
from vre.core.exceptions import ScanParseError
from vre.core.models import ResearchReport, ServiceResearch
from vre.core.operations import build_operation_plan, list_core_operations
from vre.core.planner import (
    build_core_operation_plan_dag,
    build_engagement_follow_up_plan,
    build_post_access_operation_candidates,
)
from vre.core.post_access import build_post_access_hypotheses
from vre.core.scope import ScopePolicy, ScopeRequest
from vre.core.task_attempts import build_task_attempt_history
from vre.core.task_handoff import handoff_core_operation_plan
from vre.core.tasks import TaskAction, TaskStatus
from vre.cwe_intelligence import correlate_cwe_evidence
from vre.follow_up import generate_follow_up_recommendations
from vre.input.docker import parse_docker_inspect_json
from vre.input.docker_image import parse_docker_image_inspect_json
from vre.input.kubernetes import (
    parse_kubernetes_audit_events_json,
    parse_kubernetes_inventory_json,
)
from vre.input.kubernetes_analysis import (
    KUBERNETES_ANALYZER_VERSION,
    analyze_kubernetes_assessment,
)
from vre.input.kubernetes_rbac import summarize_kubernetes_privilege_analysis
from vre.input.parser import parse_scan
from vre.network_evidence import build_network_evidence_summary
from vre.poc_engine import (
    add_poc_revision,
    claim_poc_execution_process,
    create_poc,
    generate_diagnostic_pocs_for_finding,
    generate_exploit_poc_scaffold_for_finding,
    generate_vulnerability_poc_templates_for_finding,
    get_poc,
    get_poc_execution_attempt,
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
from vre.poc_generation import build_diagnostic_poc_source
from vre.poc_runtime import (
    classify_poc_process_result,
    execute_poc_source,
    resolve_poc_runtime,
)
from vre.poc_sources import (
    assess_poc_source_applicability,
    import_reviewed_public_poc_source,
    inspect_public_poc_source,
    search_public_poc_repositories,
)
from vre.research import research_components, research_cves, research_services
from vre.storage import (
    add_asset_observation,
    add_asset_relationship,
    add_task_dependencies,
    append_evidence_record,
    attach_task_artifact_to_evidence_gap,
    count_engagement_attack_path_claims,
    count_engagement_reports,
    create_attack_path_claim,
    create_cwe_hypothesis,
    create_engagement,
    create_project,
    create_task,
    evaluate_engagement_attack_path,
    get_asset,
    get_campaign_discovery_snapshot,
    get_campaign_discovery_snapshot_by_revision,
    get_core_operation_plan,
    get_engagement,
    get_engagement_attack_path_claim,
    get_engagement_cwe_hypotheses,
    get_engagement_evidence_gap,
    get_engagement_findings,
    get_engagement_recommendations,
    get_engagement_report_source,
    get_engagement_sbom_document,
    get_engagement_task_dependency_graph,
    get_engagement_timeline,
    get_kubernetes_assessment_analysis,
    get_latest_campaign_discovery_snapshot,
    get_project,
    get_recommendation_statuses,
    get_report,
    get_sbom_document,
    get_scope_policy,
    get_task,
    get_task_artifact,
    get_task_queue_overview,
    import_docker_image_inventory,
    import_docker_inventory,
    import_kubernetes_inventory,
    list_access_contexts,
    list_all_engagement_core_operation_refreshes,
    list_asset_observations,
    list_asset_relationships,
    list_assets,
    list_campaign_discovery_snapshots,
    list_core_operation_handoffs,
    list_core_operation_plans,
    list_core_operation_task_results,
    list_core_task_artifact_reviews,
    list_cwe_hypothesis_events,
    list_engagement_attack_path_claims,
    list_engagement_evidence_gap_events,
    list_engagement_evidence_gaps,
    list_engagement_evidence_records,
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
    save_report,
    save_scope_policy,
    set_engagement_status,
    set_project_status,
    sync_engagement_evidence_gaps,
    transition_task_record,
    update_cwe_hypothesis,
    update_engagement_evidence_gap_status,
    update_engagement_stealth_strategy,
    update_finding_status,
    update_recommendation_status,
    verify_database_connection,
)
from vre.tools.registry import create_default_tool_registry


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Validate the configured PostgreSQL backend before accepting requests."""
    verify_database_connection()
    yield


app = FastAPI(
    lifespan=lifespan,
    title="Automated Penetration Testing Toolkit",
    description=(
        "Coordinate assessment workspaces, evidence analysis, task orchestration, "
        "and supported bounded tool execution through the APTT Worker. PoCs and "
        "exploit code run only after explicit operator action and risk acknowledgement."
    ),
    version=__version__,
    telemetry={"tracing": False, "metrics": False, "logs": False},
)


@app.middleware("http")
async def enforce_loopback_clients(
    request: Request,
    call_next: Callable[[Request], Awaitable[Response]],
) -> Response:
    """Reject remote clients even if the ASGI server was bound to a public interface."""
    client = request.client
    try:
        is_loopback = client is not None and ipaddress.ip_address(client.host).is_loopback
    except ValueError:
        is_loopback = False
    if not is_loopback:
        if not settings.allow_non_loopback_api:
            return JSONResponse(
                status_code=403,
                content={"detail": "Non-loopback API access is disabled by configuration."},
            )
        expected_token = settings.api_token
        supplied_token = request.headers.get("authorization", "")
        valid_token = (
            bool(expected_token)
            and supplied_token.startswith("Bearer ")
            and hmac.compare_digest(supplied_token[7:], expected_token)
        )
        if not valid_token:
            return JSONResponse(
                status_code=403,
                content={"detail": "A valid APTT API bearer token is required."},
            )
    return await call_next(request)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "version": __version__}


@app.post("/v1/parse", response_model=AnalyzeResponse, include_in_schema=False)
@app.post("/v1/analyze", response_model=AnalyzeResponse)
def analyze_endpoint(request: AnalyzeRequest) -> AnalyzeResponse:
    """Accept pasted scanner output and return normalized findings and candidates."""
    try:
        parsed = parse_scan(request)
    except ScanParseError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    if request.engagement_id is not None:
        engagement = get_engagement(request.engagement_id)
        if engagement is None:
            raise HTTPException(status_code=404, detail="Engagement not found")
        if engagement.status != "active":
            raise HTTPException(status_code=409, detail="Engagement is not active")

    if request.enrich:
        cve_ids = [cve for finding in parsed.findings for cve in finding.cve_ids]
        vulnerabilities, research_warnings, cve_sources = research_cves(cve_ids)
        service_results, service_warnings, service_sources = research_services(
            parsed.services
        )
        component_research, component_warnings, component_sources = research_components(
            parsed.components
        )
    else:
        vulnerabilities, research_warnings, cve_sources = [], [], []
        service_results = [
            ServiceResearch(fingerprint=item) for item in parsed.services
        ]
        service_warnings, service_sources = [], []
        component_research, component_warnings, component_sources = [], [], []
    persisted_cwe_hypotheses = (
        get_engagement_cwe_hypotheses(request.engagement_id)
        if request.engagement_id is not None else []
    )
    recommendations = generate_follow_up_recommendations(
        parsed.services,
        parsed.hosts,
        service_results,
        service_warnings,
        service_sources,
        parsed.findings,
        vulnerabilities,
        persisted_cwe_hypotheses,
        component_research=component_research,
    )
    evidence_gaps, coverage = build_network_evidence_summary(
        engagement_id=request.engagement_id,
        parser=parsed.parser,
        source_sha256=parsed.source_sha256,
        services=parsed.services,
        hosts=parsed.hosts,
        findings=parsed.findings,
        recommendations=recommendations,
    )
    saved_statuses = get_recommendation_statuses(
        [item.recommendation_id for item in recommendations],
        request.engagement_id,
    )
    for recommendation in recommendations:
        if recommendation.recommendation_id in saved_statuses:
            recommendation.status = saved_statuses[recommendation.recommendation_id]

    report = AnalyzeResponse(
        engagement_id=request.engagement_id,
        parser=parsed.parser,
        source_name=parsed.source_name,
        source_sha256=parsed.source_sha256,
        source_content=parsed.source_content,
        sbom_document=parsed.sbom_document,
        services=service_results,
        hosts=parsed.hosts,
        findings=parsed.findings,
        components=parsed.components,
        component_research=component_research,
        vulnerabilities=vulnerabilities,
        warnings=[
            *parsed.warnings, *research_warnings, *service_warnings, *component_warnings
        ],
        sources_queried=list(dict.fromkeys(
            [*cve_sources, *service_sources, *component_sources]
        )),
        recommendations=recommendations,
        evidence_gaps=evidence_gaps,
        coverage=coverage,
    )
    if request.store:
        save_report(report)
    return report


@app.get("/v1/reports")
def reports_endpoint(
    limit: int = 20, engagement_id: str | None = None
) -> dict[str, object]:
    """List recent reports globally or within one engagement."""
    if engagement_id is not None:
        engagement = get_engagement(engagement_id)
        if engagement is None:
            raise HTTPException(status_code=404, detail="Engagement not found")
    return {"reports": list_reports(limit, engagement_id)}


@app.get("/v1/reports/{report_id}/sbom")
def report_sbom_endpoint(report_id: int) -> Response:
    """Return the immutable original SBOM bytes associated with a report."""
    artifact = get_sbom_document(report_id)
    if artifact is None:
        raise HTTPException(status_code=404, detail="SBOM artifact not found")
    return Response(
        content=bytes(artifact["content"]),
        media_type=str(artifact["media_type"]),
        headers={
            "ETag": f'"sha256:{artifact["sha256"]}"',
            "X-Content-SHA256": str(artifact["sha256"]),
            "Content-Disposition": 'attachment; filename="source-sbom.json"',
        },
    )


@app.get("/v1/reports/{before_id}/compare/{after_id}")
def compare_reports_endpoint(before_id: int, after_id: int) -> dict[str, object]:
    """Compare two saved reports and return added, removed, and changed records."""
    before = get_report(before_id)
    after = get_report(after_id)
    if before is None or after is None:
        raise HTTPException(status_code=404, detail="One or both reports were not found")
    return compare_reports(before, after)


@app.get("/v1/reports/{report_id}", response_model=AnalyzeResponse)
def report_endpoint(report_id: int) -> AnalyzeResponse:
    """Return one complete report from local history."""
    report = get_report(report_id)
    if report is None:
        raise HTTPException(status_code=404, detail="Report not found")
    return AnalyzeResponse.model_validate(report.model_dump())



@app.put("/v1/recommendations/{recommendation_id}/status")
def recommendation_status_endpoint(
    recommendation_id: str,
    request: RecommendationStatusUpdate,
    engagement_id: str | None = None,
) -> dict[str, str]:
    """Persist an analyst-selected lifecycle status for a recommendation."""
    if not recommendation_id or len(recommendation_id) > 64:
        raise HTTPException(status_code=422, detail="Invalid recommendation ID")
    if engagement_id is not None:
        engagement = get_engagement(engagement_id)
        if engagement is None:
            raise HTTPException(status_code=404, detail="Engagement not found")
        if engagement.status != "active":
            raise HTTPException(status_code=409, detail="Engagement is not active")
    if not recommendation_exists(recommendation_id, engagement_id):
        raise HTTPException(status_code=404, detail="Recommendation not found")
    update_recommendation_status(recommendation_id, request.status, engagement_id)
    return {
        "recommendation_id": recommendation_id,
        "status": request.status,
        **({"engagement_id": engagement_id} if engagement_id else {}),
    }



@app.post("/v1/projects")
def create_project_endpoint(request: ProjectCreateRequest) -> dict[str, object]:
    """Create a project workspace."""
    try:
        project = create_project(request.name, request.description)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return project.model_dump(mode="json")


@app.get("/v1/projects/{project_id}")
def project_endpoint(project_id: str) -> dict[str, object]:
    """Return one project workspace."""
    project = get_project(project_id)
    if project is None:
        raise HTTPException(status_code=404, detail="Project not found")
    return project.model_dump(mode="json")


@app.get("/v1/projects")
def projects_endpoint() -> dict[str, object]:
    """List project workspaces."""
    return {"projects": [item.model_dump(mode="json") for item in list_projects()]}


@app.post("/v1/projects/{project_id}/engagements")
def create_engagement_endpoint(
    project_id: str, request: EngagementCreateRequest
) -> dict[str, object]:
    """Create an engagement inside an existing project."""
    try:
        engagement = create_engagement(
            project_id=project_id,
            name=request.name,
            objective=request.objective,
            assessment_profile=request.assessment_profile,
            operating_mode=request.operating_mode,
            scope_mode=request.scope_mode,
            execution_impact_profile=request.execution_impact_profile,
            stealth_strategy=request.stealth_strategy,
            scope=request.scope,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return engagement.model_dump(mode="json")


@app.get("/v1/projects/{project_id}/engagements")
def project_engagements_endpoint(project_id: str) -> dict[str, object]:
    """List engagements belonging to one project."""
    if get_project(project_id) is None:
        raise HTTPException(status_code=404, detail="Project not found")
    return {
        "engagements": [
            item.model_dump(mode="json") for item in list_engagements(project_id)
        ]
    }


@app.get("/v1/engagements/{engagement_id}")
def engagement_endpoint(engagement_id: str) -> dict[str, object]:
    """Return one engagement and its declared assessment context."""
    engagement = get_engagement(engagement_id)
    if engagement is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    return engagement.model_dump(mode="json")



@app.put("/v1/engagements/{engagement_id}/stealth-strategy")
def update_engagement_stealth_strategy_endpoint(
    engagement_id: str, request: EngagementStealthStrategyUpdate
) -> dict[str, object]:
    """Update a campaign strategy with optimistic concurrency and immutable history."""
    try:
        engagement = update_engagement_stealth_strategy(
            engagement_id,
            request.strategy,
            expected_version=request.expected_version,
            actor=request.actor,
            change_reason=request.change_reason,
        )
    except ValueError as exc:
        message = str(exc)
        status_code = 404 if message == "Engagement not found." else 409
        raise HTTPException(status_code=status_code, detail=message) from exc
    return engagement.model_dump(mode="json")


@app.get("/v1/engagements/{engagement_id}/stealth-strategy/events")
def engagement_stealth_strategy_events_endpoint(
    engagement_id: str,
) -> dict[str, object]:
    """Return immutable campaign strategy version history."""
    if get_engagement(engagement_id) is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    events = list_engagement_stealth_strategy_events(engagement_id)
    return {"events": [item.model_dump(mode="json") for item in events]}


@app.put("/v1/engagements/{engagement_id}/status")
def engagement_status_endpoint(
    engagement_id: str, request: EngagementStatusUpdate
) -> dict[str, str]:
    """Close or archive an engagement without deleting its history."""
    try:
        set_engagement_status(engagement_id, request.status)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {"engagement_id": engagement_id, "status": request.status}


@app.put("/v1/projects/{project_id}/status")
def project_status_endpoint(
    project_id: str, request: ProjectStatusUpdate
) -> dict[str, str]:
    """Archive a project after its active engagements have been closed."""
    try:
        set_project_status(project_id, request.status)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {"project_id": project_id, "status": request.status}



@app.post("/v1/engagements/{engagement_id}/assets")
def create_engagement_asset_endpoint(
    engagement_id: str, request: AssetCreateRequest
) -> dict[str, object]:
    """Record an asset identity and an engagement-scoped observation."""
    try:
        asset, observation = add_asset_observation(
            engagement_id,
            request.asset_type,
            request.value,
            display_name=request.display_name,
            source=request.source,
            source_ref=request.source_ref,
            confidence=request.confidence,
            details=request.details,
            observed_at=request.observed_at,
            created_by=request.created_by,
        )
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {
        "asset": asset.model_dump(mode="json"),
        "observation": observation.model_dump(mode="json"),
    }


@app.post("/v1/engagements/{engagement_id}/container-inventory")
def import_engagement_container_inventory_endpoint(
    engagement_id: str, request: DockerInventoryImportRequest
) -> dict[str, object]:
    """Import Docker inspect evidence and persist explicit container relationships."""
    if get_engagement(engagement_id) is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    try:
        inventory = parse_docker_inspect_json(request.raw_text)
        return import_docker_inventory(
            engagement_id,
            inventory,
            source_name=request.source_name,
            created_by=request.created_by,
        )
    except ScanParseError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.post("/v1/engagements/{engagement_id}/docker-image-inventory")
def import_engagement_docker_image_inventory_endpoint(
    engagement_id: str, request: DockerInventoryImportRequest
) -> dict[str, object]:
    """Import Docker image inspect output and exact OCI manifest digest mappings."""
    if get_engagement(engagement_id) is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    try:
        inventory = parse_docker_image_inspect_json(request.raw_text)
        return import_docker_image_inventory(
            engagement_id,
            inventory,
            source_name=request.source_name,
            created_by=request.created_by,
        )
    except ScanParseError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc




@app.post("/v1/engagements/{engagement_id}/kubernetes-inventory")
def import_engagement_kubernetes_inventory_endpoint(
    engagement_id: str, request: KubernetesInventoryImportRequest
) -> dict[str, object]:
    """Import Kubernetes API JSON with an explicit cluster identity."""
    if get_engagement(engagement_id) is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    try:
        inventory = parse_kubernetes_inventory_json(
            request.raw_text,
            cluster_id=request.cluster_id,
            cluster_name=request.cluster_name,
        )
        analysis = summarize_kubernetes_privilege_analysis(inventory)
        imported = import_kubernetes_inventory(
            engagement_id,
            inventory,
            source_name=request.source_name,
            created_by=request.created_by,
        )
        return {**imported, "rbac_analysis": analysis}
    except ScanParseError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.post("/v1/engagements/{engagement_id}/kubernetes-analysis")
def analyze_engagement_kubernetes_endpoint(
    engagement_id: str, request: KubernetesAssessmentAnalysisRequest
) -> dict[str, object]:
    """Analyze Kubernetes snapshots and append an immutable assessment history record."""
    if get_engagement(engagement_id) is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    try:
        previous = parse_kubernetes_inventory_json(
            request.previous_raw_text, cluster_id=request.cluster_id,
            cluster_name=request.cluster_name,
        )
        current = parse_kubernetes_inventory_json(
            request.current_raw_text, cluster_id=request.cluster_id,
            cluster_name=request.cluster_name,
        )
        events = parse_kubernetes_audit_events_json(request.audit_events_raw_text)
        result = analyze_kubernetes_assessment(
            previous,
            current,
            events,
            previous_captured_at=request.previous_captured_at,
            current_captured_at=request.current_captured_at,
        )
        persisted = save_kubernetes_assessment_analysis(
            engagement_id,
            cluster_id=request.cluster_id,
            previous_source_sha256=hashlib.sha256(
                request.previous_raw_text.encode("utf-8")
            ).hexdigest(),
            current_source_sha256=hashlib.sha256(
                request.current_raw_text.encode("utf-8")
            ).hexdigest(),
            audit_source_sha256=hashlib.sha256(
                request.audit_events_raw_text.encode("utf-8")
            ).hexdigest(),
            previous_source_size_bytes=len(request.previous_raw_text.encode("utf-8")),
            current_source_size_bytes=len(request.current_raw_text.encode("utf-8")),
            audit_source_size_bytes=len(request.audit_events_raw_text.encode("utf-8")),
            previous_captured_at=request.previous_captured_at,
            current_captured_at=request.current_captured_at,
            analyzer_version=KUBERNETES_ANALYZER_VERSION,
            analysis=result,
            created_by=request.created_by,
        )
        return {
            "engagement_id": engagement_id,
            "analysis_id": persisted["analysis_id"],
            "provenance": {
                key: value for key, value in persisted.items()
                if key != "analysis"
            },
            "analysis": result,
            **result,
        }
    except ScanParseError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.get("/v1/engagements/{engagement_id}/kubernetes-analyses")
def list_engagement_kubernetes_analyses_endpoint(
    engagement_id: str, cluster_id: str | None = None, limit: int = 100
) -> dict[str, object]:
    """List immutable Kubernetes assessment history metadata for one engagement."""
    if get_engagement(engagement_id) is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    return {
        "analyses": list_kubernetes_assessment_analyses(
            engagement_id, cluster_id=cluster_id, limit=limit
        )
    }


@app.get("/v1/engagements/{engagement_id}/kubernetes-analyses/{analysis_id}")
def get_engagement_kubernetes_analysis_endpoint(
    engagement_id: str, analysis_id: str
) -> dict[str, object]:
    """Retrieve one immutable Kubernetes assessment result and its provenance."""
    if get_engagement(engagement_id) is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    result = get_kubernetes_assessment_analysis(engagement_id, analysis_id)
    if result is None:
        raise HTTPException(status_code=404, detail="Kubernetes analysis not found")
    return result


def _latest_kubernetes_assessment_records(
    engagement_id: str, *, cluster_id: str | None = None
) -> list[dict[str, object]]:
    """Load the newest integrity-verified assessment result per cluster."""
    metadata = list_kubernetes_assessment_analyses(
        engagement_id, cluster_id=cluster_id, limit=500
    )
    latest_by_cluster: dict[str, dict[str, object]] = {}
    for item in metadata:
        cluster = str(item["cluster_id"])
        latest_by_cluster.setdefault(cluster, item)
    records = []
    for item in latest_by_cluster.values():
        detail = get_kubernetes_assessment_analysis(
            engagement_id, str(item["analysis_id"])
        )
        if detail is not None:
            records.append(detail)
    return sorted(
        records,
        key=lambda item: (
            str(item.get("created_at") or ""),
            str(item.get("cluster_id") or ""),
        ),
        reverse=True,
    )


def _engagement_saved_reports(engagement_id: str) -> list[ResearchReport]:
    """Load a bounded set of saved scan reports for one engagement."""
    reports: list[ResearchReport] = []
    for item in list_reports(200, engagement_id):
        report = get_report(int(item["id"]))
        if report is not None and report.engagement_id == engagement_id:
            reports.append(report)
    return reports


def _refresh_engagement_evidence_gaps(engagement_id: str) -> list[dict[str, object]]:
    """Ingest bounded immutable source snapshots into the persistent gap registry."""
    for record in _latest_kubernetes_assessment_records(engagement_id):
        analysis = record.get("analysis") or {}
        planner = analysis.get("planner_analysis") or {}
        gaps = planner.get("evidence_gaps", [])
        if gaps:
            sync_engagement_evidence_gaps(
                engagement_id,
                gaps,
                source_record_type="kubernetes_assessment_analysis",
                source_record_id=str(record["analysis_id"]),
                source_record_sha256=str(record["analysis_sha256"]),
            )
    saved_reports = sorted(
        _engagement_saved_reports(engagement_id),
        key=lambda item: (item.report_id or 0, item.generated_at),
    )
    for report in saved_reports:
        if not report.source_sha256:
            continue
        gaps = [item.model_dump(mode="json") for item in report.evidence_gaps]
        if gaps:
            sync_engagement_evidence_gaps(
                engagement_id,
                gaps,
                source_record_type="scan_report",
                source_record_id=str(report.report_id),
                source_record_sha256=report.source_sha256,
            )
    return list_engagement_evidence_gaps(engagement_id, limit=2000)


@app.get("/v1/engagements/{engagement_id}/evidence-gaps")
def engagement_evidence_gaps_endpoint(
    engagement_id: str, cluster_id: str | None = None, limit: int = 500
) -> dict[str, object]:
    """List persistent engagement-wide gap state after refreshing bounded source snapshots."""
    if get_engagement(engagement_id) is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    if not 1 <= limit <= 2000:
        raise HTTPException(status_code=422, detail="Evidence gap limit must be 1..2000")
    if cluster_id is None:
        gaps = _refresh_engagement_evidence_gaps(engagement_id)
    else:
        records = _latest_kubernetes_assessment_records(
            engagement_id, cluster_id=cluster_id
        )
        gaps = []
        for record in records:
            analysis = record.get("analysis") or {}
            planner = analysis.get("planner_analysis") or {}
            for gap in planner.get("evidence_gaps", []):
                gaps.append({
                    **gap,
                    "engagement_id": engagement_id,
                    "latest_source_record_type": "kubernetes_assessment_analysis",
                    "latest_source_record_id": record["analysis_id"],
                    "latest_source_record_sha256": record["analysis_sha256"],
                })
    for gap in gaps:
        if "latest_source_record_type" in gap:
            gap["source_record_type"] = gap["latest_source_record_type"]
            gap["source_record_id"] = gap["latest_source_record_id"]
            gap["source_record_sha256"] = gap["latest_source_record_sha256"]
            if gap["latest_source_record_type"] == "scan_report":
                gap["report_id"] = int(gap["latest_source_record_id"])
            elif gap["latest_source_record_type"] == "kubernetes_assessment_analysis":
                gap["analysis_id"] = gap["latest_source_record_id"]
                gap["analysis_sha256"] = gap["latest_source_record_sha256"]
        elif "latest_source_record_type" not in gap and cluster_id is None:
            continue
    gaps.sort(
        key=lambda item: (
            str(item.get("last_seen_at") or item.get("updated_at") or ""),
            str(item.get("gap_id") or ""),
        ),
        reverse=True,
    )
    return {
        "engagement_id": engagement_id,
        "cluster_count": len(_latest_kubernetes_assessment_records(
            engagement_id, cluster_id=cluster_id
        )),
        "report_count": len(_engagement_saved_reports(engagement_id)) if cluster_id is None else 0,
        "gap_count": len(gaps),
        "returned_count": min(len(gaps), limit),
        "truncated_count": max(0, len(gaps) - limit),
        "gaps": gaps[:limit],
        "interpretation": (
            "Gap lifecycle state is persistent and engagement-wide. Source snapshots "
            "update provenance and occurrence counts without silently resolving gaps. "
            "A later observation reopens a previously resolved or inconclusive gap. "
            "All gaps remain not_confirmed; status describes evidence collection, not "
            "vulnerability confirmation or Attack Graph relationships."
        ),
    }


@app.post("/v1/engagements/{engagement_id}/evidence-gaps/{gap_id}/status")
def update_evidence_gap_status_endpoint(
    engagement_id: str, gap_id: str, request: EvidenceGapStatusUpdate
) -> dict[str, object]:
    """Append an analyst status event without claiming vulnerability confirmation."""
    if get_engagement(engagement_id) is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    _refresh_engagement_evidence_gaps(engagement_id)
    try:
        gap = update_engagement_evidence_gap_status(
            engagement_id,
            gap_id,
            status=request.status,
            actor=request.actor,
            note=request.note,
        )
    except ValueError as exc:
        status_code = 404 if "not found" in str(exc).lower() else 409
        raise HTTPException(status_code=status_code, detail=str(exc)) from exc
    return {
        "gap": gap,
        "events": list_engagement_evidence_gap_events(engagement_id, gap_id),
        "interpretation": (
            "This is an evidence-collection lifecycle update only. Gaps cannot be "
            "marked resolved until independently sourced evidence attachments and "
            "review are available; no vulnerability or Attack Graph state is changed."
        ),
    }


@app.post(
    "/v1/engagements/{engagement_id}/evidence-gaps/{gap_id}/evidence"
)
def attach_evidence_gap_artifact_endpoint(
    engagement_id: str, gap_id: str, request: EvidenceGapArtifactAttach
) -> dict[str, object]:
    """Attach an immutable task artifact without resolving or confirming the gap."""
    if get_engagement(engagement_id) is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    _refresh_engagement_evidence_gaps(engagement_id)
    try:
        attachment = attach_task_artifact_to_evidence_gap(
            engagement_id,
            gap_id,
            task_id=request.task_id,
            artifact_id=request.artifact_id,
            actor=request.actor,
            note=request.note,
        )
    except ValueError as exc:
        status_code = 404 if "not found" in str(exc).lower() else 409
        raise HTTPException(status_code=status_code, detail=str(exc)) from exc
    return {
        "attachment": attachment,
        "interpretation": (
            "The artifact was integrity-checked and linked to this gap through an "
            "append-only event. Attachment alone does not establish that every "
            "required evidence item is present, does not resolve the gap, and does "
            "not confirm a vulnerability or create an Attack Graph relationship."
        ),
    }


@app.get("/v1/engagements/{engagement_id}/evidence-gaps/{gap_id}/events")
def evidence_gap_events_endpoint(
    engagement_id: str, gap_id: str, limit: int = 500
) -> dict[str, object]:
    """Return append-only history for one engagement evidence gap."""
    if get_engagement(engagement_id) is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    gap = get_engagement_evidence_gap(engagement_id, gap_id)
    if gap is None:
        raise HTTPException(status_code=404, detail="Evidence gap not found")
    return {
        "engagement_id": engagement_id,
        "gap_id": gap_id,
        "events": list_engagement_evidence_gap_events(
            engagement_id, gap_id, limit=limit
        ),
    }


@app.post(
    "/v1/engagements/{engagement_id}/evidence-gaps/{gap_id}/tasks"
)
def create_task_from_evidence_gap_endpoint(
    engagement_id: str, gap_id: str, request: TaskCreateRequest
) -> dict[str, object]:
    """Create an operator-selected task linked to a current evidence gap.

    The caller must provide the concrete target, action, tool, and idempotency
    key. Task creation is delegated to the ordinary lifecycle so Scope, impact,
    operating mode, approval, and audit decisions are unchanged.
    """
    if get_engagement(engagement_id) is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    _refresh_engagement_evidence_gaps(engagement_id)
    selected = get_engagement_evidence_gap(engagement_id, gap_id)
    selected_record: dict[str, object] | None = None
    if (
        selected is not None
        and selected.get("status") in {"unresolved", "in_progress"}
        and selected.get("confirmation_status") == "not_confirmed"
    ):
        selected_record = {
            "source_record_type": selected["latest_source_record_type"],
            "source_record_id": selected["latest_source_record_id"],
            "source_record_sha256": selected["latest_source_record_sha256"],
            "source_digest_kind": (
                "analysis_result"
                if selected["latest_source_record_type"] == "kubernetes_assessment_analysis"
                else "source_artifact"
            ),
        }
    else:
        selected = None
    if selected is None or selected_record is None:
        raise HTTPException(status_code=404, detail="Unresolved evidence gap not found")

    task_input = dict(request.input_data)
    if "aptt_evidence_gap" in task_input:
        raise HTTPException(
            status_code=422,
            detail="input_data.aptt_evidence_gap is reserved for evidence-gap provenance",
        )
    task_input["aptt_evidence_gap"] = {
        "gap_id": gap_id,
        "domain": selected.get("domain"),
        "source_ref": selected.get("source_ref"),
        "source_record_type": selected_record["source_record_type"],
        "source_record_id": selected_record["source_record_id"],
        "source_record_sha256": selected_record["source_record_sha256"],
        "source_digest_kind": selected_record["source_digest_kind"],
        "subject_refs": selected.get("subject_refs", []),
        "operator_target": request.target,
        "confirmation_status": "not_confirmed",
    }
    try:
        task = create_task(
            engagement_id=engagement_id,
            task_type=request.task_type,
            target=request.target,
            action=request.action,
            tool_id=request.tool_id,
            idempotency_key=request.idempotency_key,
            created_by=request.created_by,
            input_data=task_input,
            approval_required=request.approval_required,
            third_party=request.third_party,
            priority=request.priority,
        )
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {
        "task": task.model_dump(mode="json"),
        "evidence_gap": {
            "gap_id": gap_id,
            "domain": selected.get("domain"),
            "source_record_type": selected_record["source_record_type"],
            "source_record_id": selected_record["source_record_id"],
            "source_digest_kind": selected_record["source_digest_kind"],
            "confirmation_status": "not_confirmed",
            "status": selected.get("status"),
        },
        "interpretation": (
            "The task was created through the normal task lifecycle. Creating a task "
            "does not resolve the evidence gap or confirm a vulnerability; rerun the "
            "assessment with independent evidence to update its status."
        ),
    }


def _build_engagement_follow_up_plan(
    engagement_id: str, *, engagement: object | None = None
) -> dict[str, object]:
    """Build a deterministic, read-only follow-up snapshot from current evidence."""
    current_engagement = engagement or get_engagement(engagement_id)
    if current_engagement is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    gaps = _refresh_engagement_evidence_gaps(engagement_id)
    source_recommendations: list[dict[str, object]] = []
    for record in _latest_kubernetes_assessment_records(engagement_id):
        analysis = record.get("analysis") or {}
        planner = analysis.get("planner_analysis") or {}
        source_recommendations.extend(
            item for item in planner.get("recommendations", [])
            if isinstance(item, dict)
        )
    for report in _engagement_saved_reports(engagement_id):
        source_recommendations.extend(
            item.model_dump(mode="json") for item in report.recommendations
        )
    finding_records = get_engagement_findings(engagement_id)
    findings = [
        item.finding.model_copy(update={"finding_id": item.finding_id})
        for item in finding_records
    ]
    cwe_correlations = [
        {
            "cwe_id": item.cwe_id, "asset_key": item.asset_key,
            "finding_ids": list(item.finding_ids), "sources": list(item.sources),
            "independent_source_count": item.independent_source_count,
        }
        for item in correlate_cwe_evidence(findings)
    ]
    cwe_hypotheses = [
        item.model_dump(mode="json")
        for item in get_engagement_cwe_hypotheses(engagement_id)
    ]
    asset_items = list_assets(engagement_id)
    relationship_items = list_asset_relationships(engagement_id)
    return build_engagement_follow_up_plan(
        engagement=current_engagement.model_dump(mode="json"), gaps=gaps,
        recommendations=source_recommendations, cwe_correlations=cwe_correlations,
        cwe_hypotheses=cwe_hypotheses,
        assets=[
            {**item, "asset": item["asset"].model_dump(mode="json")}
            for item in asset_items
        ],
        asset_relationships=[
            {
                "source_asset_id": item.source_asset_id,
                "target_asset_id": item.target_asset_id,
                "relationship_type": item.relationship_type,
                "confidence": item.confidence,
                "source": item.source,
                "source_ref": item.source_ref,
                "evidence": item.evidence,
            }
            for item in relationship_items
        ],
        post_access_contexts=list_access_contexts(engagement_id),
        post_access_assets=asset_items,
        post_access_relationships=relationship_items,
        post_access_evidence_records=list_engagement_evidence_records(
            engagement_id, limit=None
        ),
    )


@app.get("/v1/engagements/{engagement_id}/follow-up-plan")
def engagement_follow_up_plan_endpoint(engagement_id: str) -> dict[str, object]:
    """Return one deterministic, read-only follow-up plan."""
    return _build_engagement_follow_up_plan(engagement_id)


@app.post("/v1/engagements/{engagement_id}/discovery/refresh")
def refresh_engagement_discovery_endpoint(
    engagement_id: str,
) -> dict[str, object]:
    """Refresh and persist an immutable, engagement-scoped Discovery snapshot."""
    engagement = get_engagement(engagement_id)
    if engagement is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    if engagement.status != "active":
        raise HTTPException(status_code=409, detail="Engagement is not active")
    try:
        return refresh_campaign_discovery_snapshot(
            engagement_id, actor="api"
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.get("/v1/engagements/{engagement_id}/discovery")
def engagement_discovery_endpoint(
    engagement_id: str,
) -> dict[str, object]:
    """Return the latest persisted Discovery snapshot without rebuilding it."""
    if get_engagement(engagement_id) is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    snapshot = get_latest_campaign_discovery_snapshot(engagement_id)
    if snapshot is None:
        raise HTTPException(
            status_code=404,
            detail="No Discovery snapshot exists; call POST .../discovery/refresh.",
        )
    return snapshot


@app.get("/v1/engagements/{engagement_id}/discovery/snapshots")
def engagement_discovery_history_endpoint(
    engagement_id: str, limit: int = 50
) -> dict[str, object]:
    """List immutable Discovery revisions for one Engagement."""
    if get_engagement(engagement_id) is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    if not 1 <= limit <= 200:
        raise HTTPException(status_code=422, detail="Discovery history limit must be 1..200")
    return {
        "engagement_id": engagement_id,
        "snapshots": list_campaign_discovery_snapshots(engagement_id, limit=limit),
    }


@app.get("/v1/engagements/{engagement_id}/discovery/diff")
def engagement_discovery_diff_endpoint(
    engagement_id: str,
    from_revision: int,
    to_revision: int,
) -> dict[str, object]:
    """Compare two immutable Discovery revisions within one Engagement."""
    if get_engagement(engagement_id) is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    if from_revision < 1 or to_revision < 1 or from_revision == to_revision:
        raise HTTPException(
            status_code=422,
            detail="Discovery diff requires two distinct positive revisions.",
        )
    before = get_campaign_discovery_snapshot_by_revision(
        engagement_id, from_revision
    )
    after = get_campaign_discovery_snapshot_by_revision(
        engagement_id, to_revision
    )
    if before is None or after is None:
        raise HTTPException(status_code=404, detail="Discovery revision not found")
    try:
        diff = build_campaign_discovery_diff(
            before["snapshot"], after["snapshot"]
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return {
        "from_revision": from_revision,
        "to_revision": to_revision,
        **diff,
    }


@app.get("/v1/engagements/{engagement_id}/discovery/snapshots/{snapshot_id}")
def engagement_discovery_history_item_endpoint(
    engagement_id: str, snapshot_id: str
) -> dict[str, object]:
    """Retrieve one integrity-checked Discovery revision."""
    if get_engagement(engagement_id) is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    snapshot = get_campaign_discovery_snapshot(engagement_id, snapshot_id)
    if snapshot is None:
        raise HTTPException(status_code=404, detail="Discovery snapshot not found")
    return snapshot



@app.get("/v1/core/operations")
def core_operations_endpoint(domain: str | None = None) -> dict[str, object]:
    """List selectable deterministic Core operations and their prerequisites."""
    return {"operations": list_core_operations(domain=domain)}


@app.post("/v1/engagements/{engagement_id}/operation-plan")
def engagement_operation_plan_endpoint(
    engagement_id: str, request: CoreOperationPlanRequest
) -> dict[str, object]:
    """Evaluate one operator-selected operation without requiring earlier phases.

    Caller-supplied evidence labels remain unverified until resolved from storage.
    """
    engagement = get_engagement(engagement_id)
    if engagement is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    if engagement.status != "active":
        raise HTTPException(status_code=409, detail="Engagement is not active")
    effective_inputs = dict(request.inputs)
    asset_binding: dict[str, object] | None = None
    if request.asset_id is not None:
        selected_asset = get_asset(request.asset_id, engagement_id)
        if selected_asset is None:
            raise HTTPException(status_code=404, detail="Asset not found in engagement")
        asset = selected_asset["asset"]
        operation = next(
            (
                item for item in list_core_operations()
                if item["operation_id"] == request.operation_id
            ),
            None,
        )
        contracts = [
            prerequisite
            for prerequisite in (operation or {}).get("prerequisites", [])
            if prerequisite.get("kind") == "input" and prerequisite.get("asset_types")
        ]
        if operation is None or not contracts:
            raise HTTPException(
                status_code=422,
                detail="The selected Core operation does not accept explicit asset binding",
            )
        if len(contracts) != 1:
            raise HTTPException(
                status_code=422,
                detail="The selected Core operation has an ambiguous asset-binding contract",
            )
        input_key = str(contracts[0]["key"])
        compatible_types = set(contracts[0]["asset_types"])
        if asset.asset_type not in compatible_types:
            raise HTTPException(
                status_code=422,
                detail=(
                    f"Asset type '{asset.asset_type}' cannot populate "
                    f"'{input_key}' for operation '{request.operation_id}'"
                ),
            )
        canonical_value = asset.canonical_value
        supplied_value = effective_inputs.get(input_key)
        if supplied_value not in (None, "") and str(supplied_value).strip() != canonical_value:
            raise HTTPException(
                status_code=422,
                detail=f"inputs.{input_key} conflicts with the explicitly selected asset",
            )
        effective_inputs[input_key] = canonical_value
        asset_binding = {
            "asset_id": asset.asset_id,
            "asset_type": asset.asset_type,
            "canonical_value": canonical_value,
            "input_key": input_key,
            "binding_mode": "operator_selected",
        }

    source_feedback = None
    source_cwe: dict[str, object] | None = None
    try:
        if request.source_cwe_action_id is not None:
            follow_up = _build_engagement_follow_up_plan(
                engagement_id, engagement=engagement
            )
            source_action = next(
                (
                    item for item in follow_up.get("cwe_follow_up_actions", [])
                    if isinstance(item, dict)
                    and item.get("action_id") == request.source_cwe_action_id
                ),
                None,
            )
            if source_action is None:
                raise ValueError(
                    "CWE follow-up source is no longer present in the current plan."
                )
            source_candidate = next(
                (
                    item for item in source_action.get("operation_candidates", [])
                    if isinstance(item, dict)
                    and item.get("operation_id") == request.operation_id
                    and item.get("entry_point") == request.entry_point
                ),
                None,
            )
            if source_candidate is None:
                raise ValueError(
                    "Selected operation and entry point do not match the CWE follow-up source."
                )
            source_context = source_candidate.get("source_context")
            if not isinstance(source_context, dict):
                raise ValueError("CWE follow-up source context is invalid.")
            source_cwe = {
                "action_id": source_action["action_id"],
                "cwe_id": source_action["cwe_id"],
                "asset_key": source_action["asset_key"],
                "finding_ids": list(source_action.get("finding_ids", [])),
                "operation_id": request.operation_id,
                "entry_point": request.entry_point,
                "source_context": source_context,
                "target_binding": False,
                "scope_recheck_required": True,
            }
            resolved_asset = source_context.get("asset_resolution")
            resolved_asset = (
                resolved_asset.get("asset")
                if isinstance(resolved_asset, dict) else None
            )
            if asset_binding is not None and (
                not isinstance(resolved_asset, dict)
                or resolved_asset.get("asset_id") != asset_binding.get("asset_id")
            ):
                raise ValueError(
                    "Explicit asset binding does not match the resolved CWE source asset."
                )
        if request.source_feedback is not None:
            source_reference = request.source_feedback
            source_feedback = resolve_worker_feedback_candidate(
                engagement_id=engagement_id,
                source_task_id=str(source_reference.get("source_task_id") or ""),
                source_attempt=source_reference.get("source_attempt"),
                candidate_key=str(source_reference.get("candidate_key") or ""),
                operation_id=request.operation_id,
                entry_point=request.entry_point,
                events=list_all_engagement_core_operation_refreshes(engagement_id),
            )
        plan_request = request.model_copy(update={
            "inputs": effective_inputs,
            "source_feedback": source_feedback,
        })
        verified_evidence = resolve_core_evidence_sources(
            engagement_id,
            [
                {
                    **item.model_dump(mode="json"),
                    **(
                        {"target": effective_inputs.get("target")}
                        if item.source_type == "network_report_artifact"
                        else {"base_url": effective_inputs.get("base_url")}
                        if item.source_type == "web_report_artifact"
                        else {"source_ref": effective_inputs.get("source_ref")}
                        if item.source_type == "source_code_report_artifact"
                        else {}
                    ),
                }
                for item in request.evidence_sources
            ],
            load_kubernetes_analysis=get_kubernetes_assessment_analysis,
            load_sbom_document=get_engagement_sbom_document,
            load_network_report=get_engagement_report_source,
            load_web_report=get_engagement_report_source,
            load_source_code_report=get_engagement_report_source,
        )
        reviewed_artifact_evidence = resolve_core_task_artifact_evidence(engagement_id)
        for category, record in reviewed_artifact_evidence.items():
            current = verified_evidence.setdefault(
                category, {"resolver": "combined_verified_sources", "sources": []}
            )
            current["sources"].extend(record["sources"])
        if request.entry_point == "post_access_context":
            session_ref = effective_inputs.get("session_ref")
            if not isinstance(session_ref, str) or not session_ref.strip():
                raise ValueError(
                    "Post-access Core planning requires an exact session_ref input."
                )
            access_contexts = list_access_contexts(engagement_id)
            evidence_records = list_engagement_evidence_records(
                engagement_id, limit=None
            )
            hypotheses = build_post_access_hypotheses(
                access_contexts,
                list_assets(engagement_id),
                list_asset_relationships(engagement_id),
                selected_session_id=session_ref,
            )
            candidates = build_post_access_operation_candidates(
                engagement=engagement.model_dump(mode="json"),
                hypotheses=hypotheses,
                access_contexts=access_contexts,
                evidence_records=evidence_records,
            )
            candidate = next(
                (
                    item for item in candidates
                    if item["session_id"] == session_ref
                    and item["operation_id"] == request.operation_id
                ),
                None,
            )
            if candidate is None:
                raise ValueError(
                    "Selected Access Context does not support this post-access Core operation."
                )
            for evidence_item in candidate["verified_evidence"]:
                category = str(evidence_item["key"])
                verified_evidence[category] = {
                    "resolver": evidence_item.get("resolver"),
                    "sources": evidence_item.get("sources", []),
                }
        plan = build_operation_plan(
            engagement=engagement.model_dump(mode="json"),
            operation_id=request.operation_id,
            entry_point=request.entry_point,
            inputs=effective_inputs,
            evidence=request.evidence,
            verified_evidence=verified_evidence,
        )
        if asset_binding is not None:
            plan["asset_binding"] = asset_binding
        if source_cwe is not None:
            plan["source_cwe"] = source_cwe
        stored = save_core_operation_plan(
            engagement_id,
            request=plan_request.model_dump(mode="json"),
            plan=plan,
            created_by="api",
        )
        return {
            **plan,
            "plan_id": stored["plan_id"],
            "plan_sha256": stored["plan_sha256"],
            "created_at": stored["created_at"],
            "created_by": stored["created_by"],
        }
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.get("/v1/engagements/{engagement_id}/operation-plans")
def engagement_operation_plans_endpoint(
    engagement_id: str, operation_id: str | None = None, limit: int = 100
) -> dict[str, object]:
    """List immutable Core operation planning history for one engagement."""
    if get_engagement(engagement_id) is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    if not 1 <= limit <= 500:
        raise HTTPException(status_code=422, detail="Core plan history limit must be 1..500")
    return {
        "plans": list_core_operation_plans(
            engagement_id, operation_id=operation_id, limit=limit
        )
    }


@app.post("/v1/engagements/{engagement_id}/operation-plan-dag")
def engagement_operation_plan_dag_endpoint(
    engagement_id: str, request: CoreOperationDagRequest
) -> dict[str, object]:
    """Build a verified dependency DAG from immutable plans in one Engagement."""
    if get_engagement(engagement_id) is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    plans = []
    for plan_id in request.plan_ids:
        stored = get_core_operation_plan(engagement_id, plan_id)
        if stored is None:
            raise HTTPException(
                status_code=404,
                detail=f"Core operation plan not found in this Engagement: {plan_id}",
            )
        plans.append(stored)
    try:
        return build_core_operation_plan_dag(
            engagement_id=engagement_id,
            stored_plans=plans,
            provider_choices=request.provider_choices,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.post("/v1/engagements/{engagement_id}/operation-plan-dag/tasks")
def engagement_operation_plan_dag_handoff_endpoint(
    engagement_id: str, request: CoreOperationBatchHandoffRequest
) -> dict[str, object]:
    """Stage every DAG Task, persist all edges, then publish runnable Tasks.

    Tasks start in awaiting_operator, a state the Worker cannot claim. Only after
    every Task and dependency edge is durable are Tasks started in topological
    order. An interrupted batch therefore leaves unpublished Tasks safe for retry.
    """
    engagement = get_engagement(engagement_id)
    if engagement is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    stored_by_id = {}
    for item in request.tasks:
        stored = get_core_operation_plan(engagement_id, item.plan_id)
        if stored is None:
            raise HTTPException(
                status_code=404,
                detail=f"Core operation plan not found in this Engagement: {item.plan_id}",
            )
        stored_by_id[item.plan_id] = stored
    try:
        dag = build_core_operation_plan_dag(
            engagement_id=engagement_id,
            stored_plans=list(stored_by_id.values()),
            provider_choices=request.provider_choices,
        )
        if any(
            node["external_prerequisites"] or node["unresolved_provider_choices"]
            for node in dag["nodes"]
        ):
            raise ValueError(
                "Batch handoff requires every prerequisite to be verified or provided "
                "by one selected plan; resolve external prerequisites and provider choices first."
            )
        request_by_plan = {item.plan_id: item for item in request.tasks}
        task_by_operation: dict[str, dict[str, object]] = {}
        nodes = {str(node["operation_id"]): node for node in dag["nodes"]}
        for operation_id in dag["topological_order"]:
            node = nodes[operation_id]
            item = request_by_plan[str(node["plan_id"])]
            stored = stored_by_id[item.plan_id]
            lineage: dict[str, object] = {}
            if stored.get("entry_point") == "post_access_context":
                lineage = {
                    "access_contexts": list_access_contexts(engagement_id),
                    "evidence_records": list_engagement_evidence_records(
                        engagement_id, limit=None
                    ),
                }
            satisfied = [
                str(edge["evidence_key"]) for edge in dag["edges"]
                if edge["operation_id"] == operation_id
            ]
            task_by_operation[operation_id] = handoff_core_operation_plan(
                engagement_id=engagement_id,
                engagement=engagement,
                stored_plan=stored,
                target=item.target,
                tool_id=item.tool_id,
                idempotency_key=item.idempotency_key,
                created_by=request.created_by,
                approval_required=item.approval_required,
                third_party=item.third_party,
                priority=item.priority,
                defer_dispatch=True,
                batch_satisfied_prerequisites=satisfied,
                **lineage,
            )
        task_ids = {
            operation_id: str(result["task"]["task_id"])
            for operation_id, result in task_by_operation.items()
        }
        expected_dependencies = {key: set() for key in dag["topological_order"]}
        for edge in dag["edges"]:
            expected_dependencies[str(edge["operation_id"])].add(
                task_ids[str(edge["depends_on_operation_id"])]
            )
        for operation_id in dag["topological_order"]:
            task_id = task_ids[operation_id]
            expected = expected_dependencies[operation_id]
            existing = {
                str(item["task_id"]) for item in list_task_dependencies(task_id)
            }
            if existing and existing != expected:
                raise ValueError(
                    f"Persisted dependency set for {operation_id} differs from the selected DAG."
                )
            current = get_task(task_id)
            if current is None:
                raise RuntimeError("Staged batch handoff Task disappeared.")
            if expected and not existing:
                if current.status is not TaskStatus.AWAITING_OPERATOR:
                    raise ValueError(
                        f"Cannot attach missing DAG dependencies after {operation_id} "
                        "has become runnable."
                    )
                add_task_dependencies(task_id, sorted(expected), actor=request.created_by)
        # Every dependency edge is committed before the first task becomes queued.
        published = []
        for operation_id in dag["topological_order"]:
            task_id = task_ids[operation_id]
            current = get_task(task_id)
            if current is None:
                raise RuntimeError("Staged batch handoff Task disappeared.")
            if current.status is TaskStatus.AWAITING_OPERATOR:
                current = transition_task_record(
                    task_id, TaskAction.OPERATOR_START, actor=request.created_by
                )
            task_by_operation[operation_id]["task"] = current.model_dump(mode="json")
            published.append({
                "operation_id": operation_id,
                "task_id": task_id,
                "status": current.status.value,
            })
        dag["summary"]["task_creation_performed"] = True
        dag["summary"]["execution_performed"] = False
        dag["summary"]["batch_handoff_performed"] = True
        dag["summary"]["published_task_count"] = len(published)
        return {
            "engagement_id": engagement_id,
            "dag": dag,
            "tasks": [task_by_operation[key] for key in dag["topological_order"]],
            "published": published,
            "dependencies_persisted_before_publication": True,
            "automatic_execution": False,
        }
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.get("/v1/engagements/{engagement_id}/operation-handoffs")
def engagement_operation_handoffs_endpoint(
    engagement_id: str,
    plan_id: str | None = None,
    limit: int = 100,
    before_created_at: datetime | None = None,
    before_handoff_id: str | None = None,
) -> dict[str, object]:
    """List a stable page of durable Core plan-to-Task handoffs."""
    if get_engagement(engagement_id) is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    if not 1 <= limit <= 500:
        raise HTTPException(status_code=422, detail="Core handoff history limit must be 1..500")
    if (before_created_at is None) != (before_handoff_id is None):
        raise HTTPException(
            status_code=422,
            detail="Core handoff cursor requires both timestamp and handoff ID.",
        )
    if before_created_at is not None and (
        before_created_at.tzinfo is None or before_created_at.utcoffset() is None
    ):
        raise HTTPException(
            status_code=422, detail="Core handoff cursor timestamp must include a timezone."
        )
    if before_handoff_id is not None and (
        not before_handoff_id.strip() or len(before_handoff_id) > 36
    ):
        raise HTTPException(status_code=422, detail="Core handoff cursor ID is invalid.")
    rows = list_core_operation_handoffs(
        engagement_id,
        plan_id=plan_id,
        limit=limit + 1,
        before_created_at=before_created_at,
        before_handoff_id=before_handoff_id,
    )
    has_more = len(rows) > limit
    handoffs = rows[:limit]
    last = handoffs[-1] if has_more and handoffs else None
    return {
        "engagement_id": engagement_id,
        "handoffs": handoffs,
        "has_more": has_more,
        "next_cursor": (
            {"created_at": last["created_at"], "handoff_id": last["handoff_id"]}
            if last else None
        ),
        "automatic_execution": False,
    }


@app.get("/v1/engagements/{engagement_id}/operation-plans/{plan_id}")
def engagement_operation_plan_history_item_endpoint(
    engagement_id: str, plan_id: str
) -> dict[str, object]:
    """Retrieve one immutable Core operation planning snapshot."""
    if get_engagement(engagement_id) is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    plan = get_core_operation_plan(engagement_id, plan_id)
    if plan is None:
        raise HTTPException(status_code=404, detail="Core operation plan not found")
    return plan


@app.get(
    "/v1/engagements/{engagement_id}/operation-plans/{plan_id}/artifact-reviews"
)
def core_operation_plan_artifact_reviews_endpoint(
    engagement_id: str, plan_id: str
) -> dict[str, object]:
    """Return append-only semantic review history for this plan's artifacts."""
    if get_engagement(engagement_id) is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    if get_core_operation_plan(engagement_id, plan_id) is None:
        raise HTTPException(status_code=404, detail="Core operation plan not found")
    return list_core_task_artifact_reviews(engagement_id, plan_id)


@app.post(
    "/v1/engagements/{engagement_id}/operation-plans/{plan_id}/artifacts/{artifact_id}/review"
)
def review_core_operation_task_artifact_endpoint(
    engagement_id: str, plan_id: str, artifact_id: str,
    request: CoreTaskArtifactReviewRequest,
) -> dict[str, object]:
    """Append a semantic review; accepted categories are constrained by the operation."""
    if get_engagement(engagement_id) is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    stored = get_core_operation_plan(engagement_id, plan_id)
    if stored is None:
        raise HTTPException(status_code=404, detail="Core operation plan not found")
    operation = next(
        (item for item in list_core_operations()
         if item.get("operation_id") == stored["operation_id"]),
        None,
    )
    if operation is None:
        raise HTTPException(status_code=409, detail="Core operation is no longer registered")
    try:
        return review_core_task_artifact(
            engagement_id, plan_id, artifact_id,
            decision=request.decision,
            evidence_category=request.evidence_category,
            allowed_categories=operation["expected_evidence"],
            actor=request.actor,
            rationale=request.rationale,
        )
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.get(
    "/v1/engagements/{engagement_id}/operation-plans/{plan_id}/task-results"
)
def core_operation_plan_task_results_endpoint(
    engagement_id: str, plan_id: str
) -> dict[str, object]:
    """Read Task results and verified artifact provenance for one Core plan."""
    if get_engagement(engagement_id) is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    if get_core_operation_plan(engagement_id, plan_id) is None:
        raise HTTPException(status_code=404, detail="Core operation plan not found")
    try:
        results = list_core_operation_task_results(engagement_id, plan_id)
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {
        "engagement_id": engagement_id,
        "plan_id": plan_id,
        "task_results": results,
        "evidence_promotion": "requires_semantic_review",
    }


@app.post(
    "/v1/engagements/{engagement_id}/operation-plans/{plan_id}/tasks"
)
def core_operation_plan_task_handoff_endpoint(
    engagement_id: str,
    plan_id: str,
    request: CoreOperationTaskHandoffRequest,
) -> dict[str, object]:
    """Create an explicitly requested Task from a ready immutable Core plan."""
    engagement = get_engagement(engagement_id)
    if engagement is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    stored = get_core_operation_plan(engagement_id, plan_id)
    if stored is None:
        raise HTTPException(status_code=404, detail="Core operation plan not found")
    try:
        handoff_lineage: dict[str, object] = {}
        if stored.get("entry_point") == "post_access_context":
            handoff_lineage = {
                "access_contexts": list_access_contexts(engagement_id),
                "evidence_records": list_engagement_evidence_records(
                    engagement_id, limit=None
                ),
            }
        return handoff_core_operation_plan(
            engagement_id=engagement_id,
            engagement=engagement,
            stored_plan=stored,
            target=request.target,
            tool_id=request.tool_id,
            idempotency_key=request.idempotency_key,
            created_by=request.created_by,
            approval_required=request.approval_required,
            third_party=request.third_party,
            priority=request.priority,
            **handoff_lineage,
        )
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.get("/v1/engagements/{engagement_id}/coverage")
def engagement_coverage_endpoint(
    engagement_id: str, cluster_id: str | None = None
) -> dict[str, object]:
    """Aggregate bounded coverage summaries from saved assessment snapshots."""
    if get_engagement(engagement_id) is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    if cluster_id is None:
        _refresh_engagement_evidence_gaps(engagement_id)
    records = _latest_kubernetes_assessment_records(
        engagement_id, cluster_id=cluster_id
    )
    aggregates: dict[str, dict[str, object]] = {}
    cluster_summaries = []
    report_summaries = []

    def add_dimension(
        dimension: dict[str, object], source_type: str
    ) -> None:
        domain = str(dimension["domain"])
        aggregate = aggregates.setdefault(domain, {
            "domain": domain,
            "evidence_record_count": 0,
            "unresolved_gap_count": 0,
            "source_count": 0,
            "source_types": [],
            "status": "assessed",
        })
        aggregate["evidence_record_count"] = (
            int(aggregate["evidence_record_count"])
            + int(dimension.get("evidence_record_count", 0))
        )
        aggregate["unresolved_gap_count"] = (
            int(aggregate["unresolved_gap_count"])
            + int(dimension.get("unresolved_gap_count", 0))
        )
        aggregate["source_count"] = int(aggregate["source_count"]) + 1
        source_types = aggregate["source_types"]
        if isinstance(source_types, list) and source_type not in source_types:
            source_types.append(source_type)
        status = str(dimension.get("status", "partial"))
        if status == "partial":
            aggregate["status"] = "partial"
        elif status == "assessed_with_gaps" and aggregate["status"] != "partial":
            aggregate["status"] = "assessed_with_gaps"

    for record in records:
        analysis = record.get("analysis") or {}
        planner = analysis.get("planner_analysis") or {}
        coverage_data = planner.get("coverage") or {}
        cluster_summaries.append({
            "cluster_id": record["cluster_id"],
            "analysis_id": record["analysis_id"],
            "analysis_sha256": record["analysis_sha256"],
            "coverage": coverage_data,
        })
        for dimension in coverage_data.get("dimensions", []):
            add_dimension(dimension, "kubernetes_assessment_analysis")

    saved_reports = _engagement_saved_reports(engagement_id) if cluster_id is None else []
    for report in saved_reports:
        coverage_data = (
            report.coverage.model_dump(mode="json") if report.coverage is not None else {}
        )
        report_summaries.append({
            "report_id": report.report_id,
            "parser": report.parser,
            "source_sha256": report.source_sha256,
            "generated_at": report.generated_at.isoformat(),
            "coverage": coverage_data,
        })
        for dimension in coverage_data.get("dimensions", []):
            add_dimension(dimension, "scan_report")

    if cluster_id is None:
        gap_records = list_engagement_evidence_gaps(engagement_id, limit=2000)
        lifecycle_counts: dict[str, dict[str, int]] = {}
        for gap in gap_records:
            domain = str(gap["domain"])
            counts = lifecycle_counts.setdefault(domain, {
                "unresolved": 0, "in_progress": 0, "resolved": 0, "inconclusive": 0,
            })
            counts[str(gap["status"])] += 1
        for domain, counts in lifecycle_counts.items():
            aggregate = aggregates.setdefault(domain, {
                "domain": domain,
                "evidence_record_count": 0,
                "unresolved_gap_count": 0,
                "source_count": 0,
                "source_types": [],
                "status": "partial",
            })
            aggregate["unresolved_gap_count"] = (
                counts["unresolved"] + counts["in_progress"]
            )
            if aggregate["status"] != "partial":
                aggregate["status"] = (
                    "assessed_with_gaps"
                    if aggregate["unresolved_gap_count"] > 0
                    else "assessed"
                )
    dimensions = [aggregates[key] for key in sorted(aggregates)]
    overall_status = (
        "not_assessed" if not dimensions
        else "partial" if any(item["status"] == "partial" for item in dimensions)
        else "assessed_with_gaps" if any(
            item["status"] == "assessed_with_gaps" for item in dimensions
        )
        else "assessed"
    )
    return {
        "engagement_id": engagement_id,
        "overall_status": overall_status,
        "dimensions": dimensions,
        "clusters": cluster_summaries,
        "reports": report_summaries,
        "interpretation": (
            "Coverage aggregates the supplied Kubernetes analysis snapshots and "
            "saved scan reports. Evidence counts are additive per source snapshot "
            "and are not deduplicated across reports. Historical report gaps are "
            "not automatically resolved by a later report. Coverage is not a claim "
            "of exhaustive testing or effective authorization."
        ),
    }


@app.get("/v1/engagements/{engagement_id}/assets")
def engagement_assets_endpoint(engagement_id: str) -> dict[str, object]:
    """List only assets linked to the requested engagement."""
    if get_engagement(engagement_id) is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    return {
        "assets": [
            {
                **item,
                "asset": item["asset"].model_dump(mode="json"),
                "first_seen": item["first_seen"].isoformat(),
                "last_seen": item["last_seen"].isoformat(),
                "latest_observed_at": (
                    item["latest_observed_at"].isoformat()
                    if item["latest_observed_at"] is not None else None
                ),
            }
            for item in list_assets(engagement_id)
        ]
    }


@app.get("/v1/engagements/{engagement_id}/assets/{asset_id}")
def engagement_asset_endpoint(
    engagement_id: str, asset_id: str
) -> dict[str, object]:
    """Read an asset only when it is linked to the selected engagement."""
    if get_engagement(engagement_id) is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    item = get_asset(asset_id, engagement_id)
    if item is None:
        raise HTTPException(status_code=404, detail="Asset not found in engagement")
    return {
        **item,
        "asset": item["asset"].model_dump(mode="json"),
        "first_seen": item["first_seen"].isoformat(),
        "last_seen": item["last_seen"].isoformat(),
        "latest_observed_at": (
            item["latest_observed_at"].isoformat()
            if item["latest_observed_at"] is not None else None
        ),
    }


@app.get(
    "/v1/engagements/{engagement_id}/assets/{asset_id}/observations"
)
def engagement_asset_observations_endpoint(
    engagement_id: str, asset_id: str
) -> dict[str, object]:
    """List append-only observations for one asset in one engagement."""
    if get_engagement(engagement_id) is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    if get_asset(asset_id, engagement_id) is None:
        raise HTTPException(status_code=404, detail="Asset not found in engagement")
    return {
        "observations": [
            item.model_dump(mode="json")
            for item in list_asset_observations(asset_id, engagement_id)
        ]
    }


@app.post("/v1/engagements/{engagement_id}/asset-relationships")
def create_engagement_asset_relationship_endpoint(
    engagement_id: str, request: AssetRelationshipCreateRequest
) -> dict[str, object]:
    """Record a provenance-backed relationship between two engagement assets."""
    if get_engagement(engagement_id) is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    try:
        relationship = add_asset_relationship(
            engagement_id,
            request.source_asset_id,
            request.target_asset_id,
            request.relationship_type,
            source=request.source,
            source_ref=request.source_ref,
            confidence=request.confidence,
            evidence=request.evidence,
            observed_at=request.observed_at,
            created_by=request.created_by,
        )
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return relationship.model_dump(mode="json")


@app.get("/v1/engagements/{engagement_id}/asset-relationships")
def engagement_asset_relationships_endpoint(
    engagement_id: str, asset_id: str | None = None
) -> dict[str, object]:
    """List evidence-backed relationships in one engagement, optionally by asset."""
    if get_engagement(engagement_id) is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    if asset_id is not None and get_asset(asset_id, engagement_id) is None:
        raise HTTPException(status_code=404, detail="Asset not found in engagement")
    return {
        "relationships": [
            item.model_dump(mode="json")
            for item in list_asset_relationships(engagement_id, asset_id=asset_id)
        ]
    }


@app.post("/v1/engagements/{engagement_id}/attack-path-claims")
def create_engagement_attack_path_claim_endpoint(
    engagement_id: str, request: AttackPathClaimCreateRequest
) -> dict[str, object]:
    """Persist an ordered path claim after validating engagement endpoints."""
    if get_engagement(engagement_id) is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    try:
        claim = create_attack_path_claim(
            engagement_id,
            source_asset_id=request.source_asset_id,
            terminal_asset_id=request.terminal_asset_id,
            relationship_ids=request.relationship_ids,
            impact_objective=request.impact_objective,
            created_by=request.created_by,
        )
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return claim.model_dump(mode="json")


@app.get("/v1/engagements/{engagement_id}/attack-path-claims")
def engagement_attack_path_claims_endpoint(
    engagement_id: str, limit: int = 200
) -> dict[str, object]:
    """List immutable path claims for one engagement."""
    if get_engagement(engagement_id) is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    if not 1 <= limit <= 1000:
        raise HTTPException(status_code=422, detail="Attack Path Claim limit must be 1..1000")
    return {
        "claims": [
            item.model_dump(mode="json")
            for item in list_engagement_attack_path_claims(engagement_id, limit=limit)
        ]
    }


@app.get("/v1/engagements/{engagement_id}/attack-path-claims/{claim_id}")
def engagement_attack_path_claim_endpoint(
    engagement_id: str, claim_id: str
) -> dict[str, object]:
    """Read one immutable path claim inside its engagement."""
    if get_engagement(engagement_id) is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    claim = get_engagement_attack_path_claim(engagement_id, claim_id)
    if claim is None:
        raise HTTPException(status_code=404, detail="Attack Path Claim not found")
    return claim.model_dump(mode="json")


@app.get(
    "/v1/engagements/{engagement_id}/attack-path-claims/{claim_id}/evaluation"
)
def evaluate_engagement_attack_path_endpoint(
    engagement_id: str, claim_id: str
) -> dict[str, object]:
    """Return the deterministic path evaluation and machine-readable blockers."""
    if get_engagement(engagement_id) is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    try:
        evaluation = evaluate_engagement_attack_path(engagement_id, claim_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return evaluation.model_dump(mode="json")


@app.post("/v1/engagements/{engagement_id}/evidence-records")
def create_engagement_evidence_record_endpoint(
    engagement_id: str, request: EvidenceRecordCreateRequest
) -> dict[str, object]:
    """Append evidence with server-side task, artifact, target, and subject checks."""
    if get_engagement(engagement_id) is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    try:
        record = append_evidence_record(
            engagement_id,
            subject_kind=request.subject_kind,
            subject_id=request.subject_id,
            evidence_kind=request.evidence_kind,
            outcome=request.outcome,
            source=request.source,
            actor=request.actor,
            source_version=request.source_version,
            task_id=request.task_id,
            source_ref=request.source_ref,
            artifact_id=request.artifact_id,
            artifact_sha256=request.artifact_sha256,
            observed_at=request.observed_at,
            context=request.context,
            supersedes_id=request.supersedes_id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return record.model_dump(mode="json")


@app.get("/v1/engagements/{engagement_id}/evidence-records")
def engagement_evidence_records_endpoint(
    engagement_id: str,
    subject_kind: str | None = None,
    subject_id: str | None = None,
    limit: int = 500,
) -> dict[str, object]:
    """List append-only evidence history, optionally for one exact subject."""
    if get_engagement(engagement_id) is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    if not 1 <= limit <= 2000:
        raise HTTPException(status_code=422, detail="Evidence Record limit must be 1..2000")
    if subject_kind is not None and subject_kind not in {
        "asset", "relationship", "finding", "path_claim"
    }:
        raise HTTPException(status_code=422, detail="Unsupported Evidence Record subject kind")
    try:
        records = list_engagement_evidence_records(
            engagement_id,
            subject_kind=subject_kind,
            subject_id=subject_id,
            limit=limit,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return {
        "records": [item.model_dump(mode="json") for item in records],
        "returned_count": len(records),
    }


@app.get("/v1/engagements/{engagement_id}/attack-graph")
def engagement_attack_graph_endpoint(engagement_id: str, limit: int = 500) -> dict[str, object]:
    """Return an engagement-scoped graph projection with evidence-derived states."""
    if get_engagement(engagement_id) is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    if not 1 <= limit <= 1000:
        raise HTTPException(status_code=422, detail="Attack Graph limit must be 1..1000")
    from vre.storage import get_engagement_attack_graph_projection

    return get_engagement_attack_graph_projection(
        engagement_id, limit=limit
    ).model_dump(mode="json")



@app.get("/v1/engagements/{engagement_id}/report")
def engagement_report_endpoint(
    engagement_id: str, graph_limit: int = 1000
) -> dict[str, object]:
    """Compose a read-only report from immutable reports and current evidence state."""
    engagement = get_engagement(engagement_id)
    if engagement is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    if not 1 <= graph_limit <= 1000:
        raise HTTPException(
            status_code=422, detail="Engagement report graph limit must be 1..1000"
        )
    from vre.storage import get_engagement_attack_graph_projection

    return build_engagement_report(
        engagement,
        scan_reports=_engagement_saved_reports(engagement_id),
        findings=get_engagement_findings(engagement_id),
        recommendations=get_engagement_recommendations(engagement_id),
        graph=get_engagement_attack_graph_projection(engagement_id, limit=graph_limit),
        finding_evidence=list_engagement_evidence_records(
            engagement_id, subject_kind="finding", limit=None
        ),
        source_totals={
            "scan_reports": count_engagement_reports(engagement_id),
            "path_claims": count_engagement_attack_path_claims(engagement_id),
        },
    )


@app.get("/v1/engagements/{engagement_id}/scope")
def engagement_scope_endpoint(engagement_id: str) -> dict[str, object]:
    """Return the current persisted scope policy for one engagement."""
    if get_engagement(engagement_id) is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    policy = get_scope_policy(engagement_id)
    if policy is None:
        raise HTTPException(status_code=404, detail="Scope policy not configured")
    return policy.model_dump(mode="json")


@app.post("/v1/engagements/{engagement_id}/scope")
def create_engagement_scope_endpoint(
    engagement_id: str, request: ScopePolicyCreateRequest
) -> dict[str, object]:
    """Append a new immutable scope policy version."""
    engagement = get_engagement(engagement_id)
    if engagement is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    history = list_scope_policy_history(engagement_id)
    policy_values = request.model_dump(
        exclude={"created_by", "change_reason"}
    )
    try:
        policy = ScopePolicy(
            engagement_id=engagement_id,
            version=(history[-1]["version"] + 1 if history else 1),
            **policy_values,
        )
        save_scope_policy(
            policy,
            created_by=request.created_by,
            change_reason=request.change_reason,
        )
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return policy.model_dump(mode="json")


@app.get("/v1/engagements/{engagement_id}/scope/history")
def engagement_scope_history_endpoint(engagement_id: str) -> dict[str, object]:
    """Return append-only policy version history."""
    if get_engagement(engagement_id) is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    history = list_scope_policy_history(engagement_id)
    return {
        "history": [
            {
                **{
                    key: value
                    for key, value in item.items()
                    if key != "policy"
                },
                "policy": item["policy"].model_dump(mode="json"),
            }
            for item in history
        ]
    }


@app.post("/v1/engagements/{engagement_id}/scope/evaluate")
def evaluate_engagement_scope_endpoint(
    engagement_id: str, request: ScopeEvaluationRequest
) -> dict[str, object]:
    """Evaluate and persist one decision against the current policy version."""
    if get_engagement(engagement_id) is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    scope_request = ScopeRequest(
        engagement_id=engagement_id,
        target=request.target,
        action=request.action,
        port=request.port,
        protocol=request.protocol,
        requested_at=request.requested_at or datetime.now(UTC),
        third_party=request.third_party,
    )
    try:
        decision = record_scope_decision(
            scope_request,
            created_by=request.created_by,
            task_id=request.task_id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return decision.model_dump(mode="json")


@app.get("/v1/engagements/{engagement_id}/scope/decisions")
def engagement_scope_decisions_endpoint(
    engagement_id: str, task_id: str | None = None, limit: int = 100
) -> dict[str, object]:
    """Return persisted scope decisions, optionally filtered to one task."""
    if get_engagement(engagement_id) is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    records = list_scope_decisions(
        engagement_id, task_id=task_id, limit=limit
    )
    return {
        "decisions": [
            {
                **{
                    key: value
                    for key, value in item.items()
                    if key not in {"request", "decision"}
                },
                "request": item["request"].model_dump(mode="json"),
                "decision": item["decision"].model_dump(mode="json"),
            }
            for item in records
        ]
    }


@app.get("/v1/engagements/{engagement_id}/timeline")
def engagement_timeline_endpoint(
    engagement_id: str, limit: int = 200
) -> dict[str, object]:
    """Return a unified chronological event stream for one engagement."""
    if get_engagement(engagement_id) is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    if not 1 <= limit <= 500:
        raise HTTPException(status_code=422, detail="Timeline limit must be 1..500")
    return {
        "events": [
            item.model_dump(mode="json")
            for item in get_engagement_timeline(engagement_id, limit=limit)
        ]
    }


@app.get("/v1/engagements/{engagement_id}/findings")
def engagement_findings_endpoint(engagement_id: str) -> dict[str, object]:
    """List canonical findings and lifecycle states for one engagement."""
    if get_engagement(engagement_id) is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    return {
        "findings": [
            item.model_dump(mode="json")
            for item in get_engagement_findings(engagement_id)
        ]
    }


@app.get("/v1/engagements/{engagement_id}/cwe-correlations")
def engagement_cwe_correlations_endpoint(engagement_id: str) -> dict[str, object]:
    """Return cross-source CWE evidence correlations without validating findings."""
    if get_engagement(engagement_id) is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    findings = [
        item.finding for item in get_engagement_findings(engagement_id)
    ]
    return {
        "correlations": [
            item.__dict__ if hasattr(item, "__dict__") else {
                "cwe_id": item.cwe_id,
                "asset_key": item.asset_key,
                "finding_ids": list(item.finding_ids),
                "sources": list(item.sources),
                "independent_source_count": item.independent_source_count,
                "independently_corroborated": item.independently_corroborated,
            }
            for item in correlate_cwe_evidence(findings)
        ],
        "confirmation_policy": (
            "Correlation organizes independent scanner observations only; it never "
            "confirms a vulnerability or changes Finding/CWE lifecycle state."
        ),
    }


@app.put(
    "/v1/engagements/{engagement_id}/findings/{finding_id}/status"
)
def engagement_finding_status_endpoint(
    engagement_id: str, finding_id: str, request: FindingStatusUpdate
) -> dict[str, str]:
    """Update one finding without affecting other engagements."""
    if get_engagement(engagement_id) is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    try:
        update_finding_status(
            engagement_id,
            finding_id,
            request.status,
            actor=request.actor,
            note=request.note,
        )
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {
        "engagement_id": engagement_id,
        "finding_id": finding_id,
        "status": request.status,
    }


@app.get(
    "/v1/engagements/{engagement_id}/findings/{finding_id}/events"
)
def engagement_finding_events_endpoint(
    engagement_id: str, finding_id: str
) -> dict[str, object]:
    """List append-only analyst decisions for one finding."""
    if get_engagement(engagement_id) is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    if not any(
        item.finding_id == finding_id
        for item in get_engagement_findings(engagement_id)
    ):
        raise HTTPException(status_code=404, detail="Finding not found")
    return {
        "events": [
            item.model_dump(mode="json")
            for item in list_finding_events(engagement_id, finding_id)
        ]
    }


@app.get("/v1/engagements/{engagement_id}/recommendations")
def engagement_recommendations_endpoint(engagement_id: str) -> dict[str, object]:
    """List canonical recommendations aggregated across reports in one engagement."""
    if get_engagement(engagement_id) is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    return {
        "recommendations": [
            item.model_dump(mode="json")
            for item in get_engagement_recommendations(engagement_id)
        ]
    }



@app.post("/v1/engagements/{engagement_id}/tasks")
def create_task_endpoint(
    engagement_id: str, request: TaskCreateRequest
) -> dict[str, object]:
    """Create an idempotent task after queue-time Scope and impact checks."""
    try:
        task = create_task(
            engagement_id=engagement_id,
            task_type=request.task_type,
            target=request.target,
            action=request.action,
            tool_id=request.tool_id,
            idempotency_key=request.idempotency_key,
            created_by=request.created_by,
            input_data=request.input_data,
            approval_required=request.approval_required,
            third_party=request.third_party,
            priority=request.priority,
        )
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return task.model_dump(mode="json")


@app.get("/v1/engagements/{engagement_id}/task-queue")
def engagement_task_queue_endpoint(engagement_id: str) -> dict[str, object]:
    """Return exact queue depth, per-tool counts and Worker lease health."""
    if get_engagement(engagement_id) is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    return get_task_queue_overview(engagement_id)


@app.get("/v1/engagements/{engagement_id}/tasks")
def list_engagement_tasks_endpoint(
    engagement_id: str,
    status: TaskStatus | None = None,
    limit: int = 100,
) -> dict[str, object]:
    """List persistent tasks in one engagement."""
    if get_engagement(engagement_id) is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    return {
        "tasks": [
            item.model_dump(mode="json")
            for item in list_tasks(engagement_id, status=status, limit=limit)
        ]
    }


@app.get("/v1/engagements/{engagement_id}/artifacts")
def engagement_artifacts_endpoint(
    engagement_id: str, limit: int = 500
) -> dict[str, object]:
    """List immutable evidence metadata across recent tasks in one engagement."""
    if get_engagement(engagement_id) is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    if not 1 <= limit <= 500:
        raise HTTPException(status_code=422, detail="Artifact task limit must be 1..500")
    artifacts = [
        artifact
        for task in list_tasks(engagement_id, limit=limit)
        for artifact in list_task_artifacts(task.task_id)
    ]
    artifacts.sort(
        key=lambda item: (str(item.get("created_at", "")), str(item.get("artifact_id", ""))),
        reverse=True,
    )
    return {"artifacts": artifacts}


@app.get("/v1/tasks/{task_id}")
def task_endpoint(task_id: str) -> dict[str, object]:
    """Return one task and its current lifecycle state."""
    task = get_task(task_id)
    if task is None:
        raise HTTPException(status_code=404, detail="Task not found")
    return task.model_dump(mode="json")



@app.get("/v1/tasks/{task_id}/events/stream")
async def task_events_stream_endpoint(
    task_id: str, after_event_id: int = 0,
) -> StreamingResponse:
    """Stream task lifecycle and PoC stdout/stderr events using Server-Sent Events."""
    if get_task(task_id) is None:
        raise HTTPException(status_code=404, detail="Task not found")
    if after_event_id < 0:
        raise HTTPException(status_code=422, detail="Event cursor must be non-negative")

    async def event_stream():
        cursor = after_event_id
        deadline = asyncio.get_running_loop().time() + 300
        while asyncio.get_running_loop().time() < deadline:
            events = await asyncio.to_thread(
                list_task_events, task_id, limit=250, after_event_id=cursor
            )
            for item in events:
                payload = {
                    "event_id": item.event_id, "event_type": item.event_type,
                    "from_status": item.from_status, "to_status": item.to_status,
                    "actor": item.actor, "payload": item.payload,
                    "created_at": item.created_at,
                }
                yield (
                    f"id: {item.event_id}\nevent: task\ndata: "
                    + json.dumps(payload, ensure_ascii=False, default=str)
                    + "\n\n"
                )
                cursor = item.event_id
            task = await asyncio.to_thread(get_task, task_id)
            if task is None or task.status.value in {
                "succeeded", "failed", "blocked", "cancelled"
            }:
                if not events:
                    return
            if not events:
                yield ": keep-alive\n\n"
                await asyncio.sleep(0.5)

    return StreamingResponse(
        event_stream(), media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.get("/v1/engagements/{engagement_id}/task-graph")
def engagement_task_dependency_graph_endpoint(
    engagement_id: str, limit: int = 1000
) -> dict[str, object]:
    """Return the bounded task dependency graph for one Engagement."""
    try:
        return get_engagement_task_dependency_graph(engagement_id, limit=limit)
    except ValueError as exc:
        status_code = 404 if str(exc).startswith("Unknown engagement:") else 422
        raise HTTPException(status_code=status_code, detail=str(exc)) from exc


@app.get("/v1/tasks/{task_id}/dependencies")
def task_dependencies_endpoint(task_id: str) -> dict[str, object]:
    """Return prerequisite states and whether each dependency is satisfied."""
    try:
        dependencies = list_task_dependencies(task_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {
        "task_id": task_id,
        "dependencies": dependencies,
        "ready": all(item["satisfied"] for item in dependencies),
        "failed_prerequisites": [
            item["task_id"] for item in dependencies if item["terminal_failure"]
        ],
    }


@app.post("/v1/tasks/{task_id}/dependencies")
def add_task_dependencies_endpoint(
    task_id: str, request: TaskDependencyRequest
) -> dict[str, object]:
    """Atomically attach same-engagement prerequisites before dispatch."""
    try:
        dependencies = add_task_dependencies(
            task_id, request.depends_on_task_ids, actor=request.actor
        )
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {"task_id": task_id, "dependencies": dependencies}


@app.post("/v1/tasks/{task_id}/transition")
def task_transition_endpoint(
    task_id: str, request: TaskTransitionRequest
) -> dict[str, object]:
    """Apply one validated task state transition."""
    try:
        task = transition_task_record(
            task_id,
            request.action,
            actor=request.actor,
            result=request.result,
            error=request.error,
            retry_acknowledged=request.acknowledge_uncertain,
            retry_reason=request.retry_reason,
        )
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return task.model_dump(mode="json")


@app.get("/v1/tasks/{task_id}/artifacts")
def task_artifacts_endpoint(task_id: str) -> dict[str, object]:
    """List immutable task artifact metadata without returning binary content."""
    if get_task(task_id) is None:
        raise HTTPException(status_code=404, detail="Task not found")
    return {"artifacts": list_task_artifacts(task_id)}


@app.get("/v1/tasks/{task_id}/artifacts/{artifact_id}")
def task_artifact_download_endpoint(task_id: str, artifact_id: str) -> Response:
    """Download the exact immutable artifact bytes stored for a task."""
    artifact = get_task_artifact(task_id, artifact_id)
    if artifact is None:
        raise HTTPException(status_code=404, detail="Task artifact not found")
    filename = quote(str(artifact["name"]), safe="")
    return Response(
        content=artifact["content"],
        media_type=str(artifact["media_type"]),
        headers={
            "Content-Disposition": f"attachment; filename*=UTF-8''{filename}",
            "X-Content-SHA256": str(artifact["sha256"]),
            "Cache-Control": "no-store",
        },
    )


@app.get("/v1/tasks/{task_id}/attempts")
def task_attempts_endpoint(task_id: str) -> dict[str, object]:
    """Return per-dispatch attempt history with artifact provenance."""
    task = get_task(task_id)
    if task is None:
        raise HTTPException(status_code=404, detail="Task not found")
    try:
        return build_task_attempt_history(
            task=task,
            events=list_task_events(task_id, limit=1000),
            artifacts=list_task_artifacts(task_id),
        )
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.get("/v1/tasks/{task_id}/events")
def task_events_endpoint(
    task_id: str, after_event_id: int = 0, limit: int = 200
) -> dict[str, object]:
    """Return bounded task events after a cursor, including live process output."""
    if get_task(task_id) is None:
        raise HTTPException(status_code=404, detail="Task not found")
    if after_event_id < 0 or not 1 <= limit <= 1000:
        raise HTTPException(
            status_code=422,
            detail="Event cursor must be non-negative and limit must be 1..1000",
        )
    events = list_task_events(task_id, limit=limit, after_event_id=after_event_id)
    return {
        "task_id": task_id,
        "events": [
            item.model_dump(mode="json") for item in events
        ],
        "next_event_id": events[-1].event_id if events else after_event_id,
    }



@app.get("/v1/tasks/{task_id}/events/stream")
async def task_events_stream_endpoint(
    task_id: str, after_event_id: int = 0,
) -> StreamingResponse:
    """Stream task lifecycle and PoC output events as Server-Sent Events."""
    if get_task(task_id) is None:
        raise HTTPException(status_code=404, detail="Task not found")
    if after_event_id < 0:
        raise HTTPException(
            status_code=422, detail="Event cursor must be non-negative"
        )

    async def event_stream() -> AsyncIterator[str]:
        cursor = after_event_id
        deadline = asyncio.get_running_loop().time() + 300
        while asyncio.get_running_loop().time() < deadline:
            events = await asyncio.to_thread(
                list_task_events, task_id, limit=250, after_event_id=cursor
            )
            for item in events:
                payload = item.model_dump(mode="json")
                yield (
                    f"id: {item.event_id}\\nevent: task\\ndata: "
                    + json.dumps(payload, ensure_ascii=False, default=str)
                    + "\\n\\n"
                )
                cursor = item.event_id
            task = await asyncio.to_thread(get_task, task_id)
            terminal = task is None or getattr(
                task.status, "value", task.status
            ) in {"succeeded", "failed", "blocked", "cancelled"}
            if terminal and not events:
                return
            if not events:
                yield ": keep-alive\\n\\n"
                await asyncio.sleep(0.5)

    return StreamingResponse(
        event_stream(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.post("/v1/pocs/context")
def resolve_poc_context_endpoint(request: PoCContextRequest) -> dict[str, object]:
    """Resolve CVE/CWE independently and describe evidence needed for generation."""
    try:
        return resolve_poc_context(**request.model_dump())
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.post(
    "/v1/engagements/{engagement_id}/findings/{finding_id}/pocs/generate-diagnostics"
)
def generate_finding_diagnostic_pocs_endpoint(
    engagement_id: str,
    finding_id: str,
    request: FindingDiagnosticPoCGenerateRequest,
) -> dict[str, object]:
    """Generate only diagnostics supported by the Finding's declared CWE context."""
    try:
        return generate_diagnostic_pocs_for_finding(
            engagement_id=engagement_id,
            finding_id=finding_id,
            author=request.author,
            timeout_seconds=request.timeout_seconds,
            parameter_name=request.parameter_name,
            reflection_marker=request.reflection_marker,
        )
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc



@app.post(
    "/v1/engagements/{engagement_id}/findings/{finding_id}/pocs/generate-templates"
)
def generate_finding_vulnerability_poc_templates_endpoint(
    engagement_id: str,
    finding_id: str,
    request: FindingVulnerabilityPoCTemplateRequest,
) -> dict[str, object]:
    """Generate one editable PoC template for each declared CWE and CVE."""
    try:
        return generate_vulnerability_poc_templates_for_finding(
            engagement_id=engagement_id, finding_id=finding_id, author=request.author,
        )
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.post(
    "/v1/engagements/{engagement_id}/findings/{finding_id}/pocs/generate-exploit-scaffold"
)
def generate_finding_exploit_poc_scaffold_endpoint(
    engagement_id: str,
    finding_id: str,
    request: FindingExploitPoCGenerateRequest,
) -> dict[str, object]:
    """Create an editable exploit-development scaffold without inferring an exploit."""
    try:
        return generate_exploit_poc_scaffold_for_finding(
            engagement_id=engagement_id,
            finding_id=finding_id,
            author=request.author,
        )
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.post("/v1/pocs/generate/diagnostic")
def generate_diagnostic_poc_endpoint(
    request: DiagnosticPoCGenerateRequest,
) -> dict[str, object]:
    """Generate and persist a deterministic diagnostic source; never execute it."""
    try:
        generated = build_diagnostic_poc_source(
            template=request.template,
            timeout_seconds=request.timeout_seconds,
            expected_status=request.expected_status,
            header_name=request.header_name,
            header_value=request.header_value,
            body_marker=request.body_marker,
            parameter_name=request.parameter_name,
            reflection_marker=request.reflection_marker,
            cwe_ids=request.cwe_ids,
        )
        record = create_poc(
            title=request.title,
            purpose=request.purpose,
            origin="generated_diagnostic",
            poc_type="diagnostic",
            language="python",
            source_code=str(generated["source_code"]),
            author=request.author,
            engagement_id=request.engagement_id,
            finding_id=request.finding_id,
            cve_ids=request.cve_ids,
            cwe_ids=request.cwe_ids,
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
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {
        "poc": record.model_dump(mode="json"),
        "revision": revision.model_dump(mode="json"),
        "generation": {
            key: value for key, value in generated.items()
            if key != "source_code"
        },
        "execution_performed": False,
        "network_requests_performed": 0,
    }


@app.post("/v1/pocs/sources/search")
def search_public_poc_sources_endpoint(
    request: PoCPublicSourceSearchRequest,
) -> dict[str, object]:
    """Find unverified public repository leads without downloading or executing source."""
    try:
        return search_public_poc_repositories(**request.model_dump())
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.post("/v1/pocs/sources/applicability")
def assess_public_poc_source_applicability_endpoint(
    request: PoCSourceApplicabilityRequest,
) -> dict[str, object]:
    """Compare declared source claims with target evidence; never infer a verdict."""
    try:
        return assess_poc_source_applicability(
            source_claims=request.source_claims,
            target_evidence=request.target_evidence,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.post("/v1/pocs/sources/inspect")
def inspect_public_poc_source_endpoint(
    request: PoCPublicSourceInspectRequest,
) -> dict[str, object]:
    """Fetch and statically review an allowlisted GitHub source without importing it."""
    try:
        return inspect_public_poc_source(
            request.source_url, timeout_seconds=request.timeout_seconds
        )
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.post("/v1/pocs/sources/import")
def import_public_poc_source_endpoint(
    request: PoCPublicSourceImportRequest,
) -> dict[str, object]:
    """Import a public source only after explicit source and license review."""
    try:
        return import_reviewed_public_poc_source(**request.model_dump())
    except ValueError as exc:
        status = 404 if "not found" in str(exc).lower() else 409
        raise HTTPException(status_code=status, detail=str(exc)) from exc


@app.post("/v1/pocs")
def create_poc_endpoint(request: PoCCreateRequest) -> dict[str, object]:
    """Create a PoC and its first immutable source snapshot; source is never executed."""
    try:
        record = create_poc(**request.model_dump())
        revision = next(
            item for item in list_poc_revisions(record.poc_id)
            if item.revision_number == record.current_revision
        )
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {"poc": record.model_dump(mode="json"), "revision": revision.model_dump(mode="json")}


@app.get("/v1/pocs")
def list_pocs_endpoint(
    engagement_id: str | None = None, finding_id: str | None = None, limit: int = 100
) -> dict[str, object]:
    """List reusable PoCs, optionally scoped to one campaign or finding."""
    if engagement_id is not None and get_engagement(engagement_id) is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    return {
        "pocs": [
            item.model_dump(mode="json")
            for item in list_pocs(
                engagement_id=engagement_id, finding_id=finding_id, limit=limit
            )
        ]
    }


@app.get("/v1/pocs/{poc_id}")
def get_poc_endpoint(poc_id: str) -> dict[str, object]:
    """Return a PoC identity, immutable revisions and validation history."""
    record = get_poc(poc_id)
    if record is None:
        raise HTTPException(status_code=404, detail="PoC not found")
    execution_attempts = list_poc_execution_attempts(poc_id)
    return {
        "poc": record.model_dump(mode="json"),
        "revisions": [item.model_dump(mode="json") for item in list_poc_revisions(poc_id)],
        "validations": [
            item.model_dump(mode="json") for item in list_poc_validations(poc_id)
        ],
        "execution_attempts": [
            item.model_dump(mode="json") for item in execution_attempts
        ],
        "execution_history": [
            {
                "attempt": item.model_dump(mode="json"),
                "events": list_poc_execution_events(item.attempt_id),
            }
            for item in execution_attempts
        ],
    }


@app.post("/v1/pocs/{poc_id}/revisions")
def add_poc_revision_endpoint(
    poc_id: str, request: PoCRevisionCreateRequest
) -> dict[str, object]:
    """Append a source revision without overwriting prior PoC content."""
    try:
        revision = add_poc_revision(poc_id, **request.model_dump())
        validation = validate_poc(poc_id, revision_number=revision.revision_number)
    except ValueError as exc:
        status = 404 if str(exc) == "PoC not found." else 409
        raise HTTPException(status_code=status, detail=str(exc)) from exc
    payload = revision.model_dump(mode="json")
    payload["validation"] = validation.model_dump(mode="json")
    payload["source_executed"] = False
    return payload


@app.post("/v1/pocs/{poc_id}/validate")
def validate_poc_endpoint(
    poc_id: str, revision_number: int | None = None
) -> dict[str, object]:
    """Run static, non-executing checks against an exact PoC revision."""
    try:
        result = validate_poc(poc_id, revision_number=revision_number)
    except ValueError as exc:
        status = 404 if "not found" in str(exc).lower() else 409
        raise HTTPException(status_code=status, detail=str(exc)) from exc
    return result.model_dump(mode="json")


@app.post("/v1/pocs/{poc_id}/execution-attempts")
def start_poc_execution_attempt_endpoint(
    poc_id: str, request: PoCExecutionStartRequest
) -> dict[str, object]:
    """Start an explicitly acknowledged attempt against a validated PoC revision."""
    try:
        attempt = start_poc_execution_attempt(poc_id, **request.model_dump())
    except ValueError as exc:
        status = 404 if str(exc) in {"PoC not found.", "PoC revision not found."} else 409
        raise HTTPException(status_code=status, detail=str(exc)) from exc
    worker_queued = request.execution_mode == "worker_queued"
    return {
        "attempt": attempt.model_dump(mode="json"),
        "source_execution_performed": False,
        "operator_execution_required": not worker_queued,
        "worker_queued": worker_queued,
        "task_id": attempt.task_id,
    }


@app.post("/v1/pocs/{poc_id}/run")
def run_poc_endpoint(
    poc_id: str, request: PoCExecutionRunRequest
) -> dict[str, object]:
    """Execute the requested source revision and persist its operator-run result."""
    poc = get_poc(poc_id)
    if poc is None:
        raise HTTPException(status_code=404, detail="PoC not found")
    revision_number = request.revision_number or poc.current_revision
    revision = get_poc_revision(poc_id, revision_number)
    if revision is None:
        raise HTTPException(status_code=404, detail="PoC revision not found")
    runtime_command = request.runtime_command or poc.runtime
    try:
        resolve_poc_runtime(poc.language, runtime_command)
        attempt = start_poc_execution_attempt(
            poc_id,
            actor=request.actor,
            idempotency_key=request.idempotency_key,
            risk_acknowledged=request.risk_acknowledged,
            acknowledgement_reason=request.acknowledgement_reason,
            revision_number=revision_number,
        )
    except ValueError as exc:
        status = 404 if "not found" in str(exc).lower() else 409
        raise HTTPException(status_code=status, detail=str(exc)) from exc

    try:
        claimed = claim_poc_execution_process(attempt.attempt_id, actor=request.actor)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    if not claimed:
        raise HTTPException(
            status_code=409,
            detail="PoC execution attempt already has a process execution in progress.",
        )

    process = execute_poc_source(
        source_code=revision.source_code,
        language=poc.language,
        runtime_command=runtime_command,
        arguments=request.arguments,
        cwd=request.working_directory,
        timeout_seconds=request.timeout_seconds,
        filename_stem=f"revision-{revision_number}",
    )
    outcome, summary = classify_poc_process_result(process)
    try:
        finalized = record_poc_execution_result(
            attempt.attempt_id,
            outcome=outcome,
            summary=summary[:4000],
            actor=request.actor,
            task_id=attempt.task_id,
            process_result=process,
        )
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {
        "attempt": finalized.model_dump(mode="json"),
        "process": process,
        "events": list_poc_execution_events(attempt.attempt_id),
    }


@app.post("/v1/pocs/{poc_id}/execution-attempts/{attempt_id}/result")
def record_poc_execution_result_endpoint(
    poc_id: str, attempt_id: str, request: PoCExecutionResultRequest
) -> dict[str, object]:
    """Record an externally performed result and exact evidence references."""
    attempt = get_poc_execution_attempt(attempt_id)
    if attempt is None or attempt.poc_id != poc_id:
        raise HTTPException(status_code=404, detail="PoC execution attempt not found")
    try:
        result = record_poc_execution_result(attempt_id, **request.model_dump())
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {
        "attempt": result.model_dump(mode="json"),
        "events": list_poc_execution_events(attempt_id),
    }


@app.get("/v1/tools/capabilities")
def tool_capabilities_endpoint(
    domain: str | None = None,
    action: str | None = None,
    platform: str | None = None,
    import_format: str | None = None,
) -> dict[str, object]:
    """List declared tool capabilities without probing or executing binaries."""
    capabilities = create_default_tool_registry().list(
        domain=domain,
        action=action,
        platform=platform,
        import_format=import_format,
    )
    return {
        "tools": [item.model_dump(mode="json") for item in capabilities]
    }


@app.get("/v1/tools/{tool_id}/profile")
def tool_profile_endpoint(tool_id: str) -> dict[str, object]:
    """Read the shared validated tool profile and named presets."""
    capability = create_default_tool_registry().get(tool_id)
    if capability is None:
        raise HTTPException(status_code=404, detail="Tool capability not found")
    store = ToolOptionProfileStore()
    return {
        "capability": capability.model_dump(mode="json"),
        "profile": store.get_profile(tool_id),
        "presets": store.list_named_presets(tool_id),
    }


@app.put("/v1/tools/{tool_id}/profile")
def update_tool_profile_endpoint(
    tool_id: str, request: ToolProfileUpdateRequest
) -> dict[str, object]:
    """Save a validated shared tool profile used by CLI, TUI, API and Worker."""
    capability = create_default_tool_registry().get(tool_id)
    if capability is None:
        raise HTTPException(status_code=404, detail="Tool capability not found")
    try:
        profile = ToolOptionProfileStore().save_profile(capability, request.options)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return {"tool_id": tool_id, "profile": profile}


@app.post("/v1/tools/{tool_id}/presets")
def save_tool_preset_endpoint(
    tool_id: str, request: ToolPresetSaveRequest
) -> dict[str, object]:
    """Save a named preset through the same schema validation as CLI and TUI."""
    capability = create_default_tool_registry().get(tool_id)
    if capability is None:
        raise HTTPException(status_code=404, detail="Tool capability not found")
    store = ToolOptionProfileStore()
    try:
        store.save_named_preset(capability, request.name, request.options)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return {
        "tool_id": tool_id,
        "name": request.name,
        "presets": store.list_named_presets(tool_id),
    }


@app.post("/v1/tools/{tool_id}/presets/{preset_name}/activate")
def activate_tool_preset_endpoint(
    tool_id: str, preset_name: str
) -> dict[str, object]:
    """Activate a named preset as the shared profile consumed by Worker."""
    capability = create_default_tool_registry().get(tool_id)
    if capability is None:
        raise HTTPException(status_code=404, detail="Tool capability not found")
    try:
        profile = ToolOptionProfileStore().activate_named_preset(
            capability, preset_name
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {"tool_id": tool_id, "name": preset_name, "profile": profile}


@app.delete("/v1/tools/{tool_id}/presets/{preset_name}")
def delete_tool_preset_endpoint(
    tool_id: str, preset_name: str
) -> dict[str, object]:
    """Delete one named preset without changing the currently active profile."""
    capability = create_default_tool_registry().get(tool_id)
    if capability is None:
        raise HTTPException(status_code=404, detail="Tool capability not found")
    store = ToolOptionProfileStore()
    if not store.delete_named_preset(tool_id, preset_name):
        raise HTTPException(status_code=404, detail="Named tool preset not found")
    return {
        "tool_id": tool_id,
        "deleted": True,
        "presets": store.list_named_presets(tool_id),
    }


@app.get("/v1/engagements/{engagement_id}/cwe-hypotheses")
def engagement_cwe_hypotheses_endpoint(
    engagement_id: str, finding_id: str | None = None
) -> dict[str, object]:
    """List persistent CWE hypotheses independently from finding status."""
    if get_engagement(engagement_id) is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    return {
        "hypotheses": [
            item.model_dump(mode="json")
            for item in get_engagement_cwe_hypotheses(engagement_id, finding_id)
        ]
    }


@app.post("/v1/engagements/{engagement_id}/findings/{finding_id}/cwe-hypotheses")
def create_engagement_cwe_hypothesis_endpoint(
    engagement_id: str, finding_id: str, request: CweHypothesisCreateRequest
) -> dict[str, object]:
    """Create one CWE hypothesis attached to a canonical engagement finding."""
    from vre.core.cwe_records import CweHypothesisRecord

    try:
        record = create_cwe_hypothesis(
            CweHypothesisRecord(
                engagement_id=engagement_id,
                finding_id=finding_id,
                **request.model_dump(),
            )
        )
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return record.model_dump(mode="json")


@app.put("/v1/engagements/{engagement_id}/cwe-hypotheses/{hypothesis_id}")
def update_engagement_cwe_hypothesis_endpoint(
    engagement_id: str, hypothesis_id: str, request: CweHypothesisUpdateRequest
) -> dict[str, object]:
    """Update mapping confidence/evidence and append status history."""
    try:
        record = update_cwe_hypothesis(
            engagement_id,
            hypothesis_id,
            status=request.status,
            confidence=request.confidence,
            rationale=request.rationale,
            evidence_refs=request.evidence_refs,
            contradictory_evidence_refs=request.contradictory_evidence_refs,
            missing_evidence=request.missing_evidence,
            validation_guidance=request.validation_guidance,
            domain=request.domain,
            affected_assets=request.affected_assets,
            preconditions=request.preconditions,
            alternative_explanations=request.alternative_explanations,
            actor=request.actor,
            note=request.note,
        )
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return record.model_dump(mode="json")


@app.get("/v1/engagements/{engagement_id}/cwe-hypotheses/{hypothesis_id}/events")
def engagement_cwe_hypothesis_events_endpoint(
    engagement_id: str, hypothesis_id: str
) -> dict[str, object]:
    """Return immutable history for one CWE hypothesis."""
    if get_engagement(engagement_id) is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    events = list_cwe_hypothesis_events(engagement_id, hypothesis_id)
    if not events:
        raise HTTPException(status_code=404, detail="CWE hypothesis not found")
    return {"events": [item.model_dump(mode="json") for item in events]}

