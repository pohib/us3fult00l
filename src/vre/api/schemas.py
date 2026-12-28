"""API request and response schemas."""

import math
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, field_validator

from vre.core.assets import AssetConfidence, AssetType
from vre.core.findings import FindingStatus
from vre.core.models import ResearchReport, ScanInput
from vre.core.operating import StealthStrategy
from vre.core.poc import PoCOrigin, PoCType
from vre.core.scope import ScopeAction, ScopeMode, ScopeRule
from vre.core.tasks import TaskAction


class AnalyzeRequest(ScanInput):
    """Submit raw scanner output for vulnerability research."""

    enrich: bool = True
    store: bool = True
    engagement_id: str | None = Field(default=None, min_length=36, max_length=36)


class AnalyzeResponse(ResearchReport):
    """Normalized research report returned to LLM clients."""


class FindingStatusUpdate(BaseModel):
    """Update an engagement finding lifecycle state."""

    status: FindingStatus
    actor: str = Field(default="operator", min_length=1, max_length=256)
    note: str | None = Field(default=None, max_length=2000)
class PoCContextRequest(BaseModel):
    """Resolve independent CVE/CWE context and generation evidence requirements."""

    engagement_id: str | None = Field(default=None, min_length=36, max_length=36)
    finding_id: str | None = Field(default=None, min_length=24, max_length=24)
    cve_ids: list[str] = Field(default_factory=list, max_length=100)
    cwe_ids: list[str] = Field(default_factory=list, max_length=100)


class FindingDiagnosticPoCGenerateRequest(BaseModel):
    """Generate diagnostic PoCs from explicit Finding CWE context."""

    author: str = Field(default="operator", min_length=1, max_length=256)
    timeout_seconds: int = Field(default=10, ge=1)
    parameter_name: str | None = Field(default=None, max_length=64)
    reflection_marker: str | None = Field(default=None, max_length=128)


class FindingExploitPoCGenerateRequest(BaseModel):
    """Create an editable exploit-development scaffold from Finding provenance."""

    author: str = Field(default="operator", min_length=1, max_length=256)

class FindingVulnerabilityPoCTemplateRequest(BaseModel):
    """Generate editable CWE/CVE-specific PoC templates for a Finding."""

    author: str = Field(default="operator", min_length=1, max_length=256)



class DiagnosticPoCGenerateRequest(BaseModel):
    """Generate a deterministic, non-executing HTTP diagnostic PoC."""

    template: Literal[
        "http_status", "http_header", "http_body_marker", "http_reflected_marker",
        "http_security_headers", "http_cookie_flags", "http_cors_origin"
    ]
    title: str = Field(min_length=1, max_length=256)
    purpose: str = Field(min_length=1, max_length=4000)
    author: str = Field(min_length=1, max_length=256)
    engagement_id: str | None = Field(default=None, min_length=36, max_length=36)
    finding_id: str | None = Field(default=None, min_length=24, max_length=24)
    cve_ids: list[str] = Field(default_factory=list, max_length=100)
    cwe_ids: list[str] = Field(default_factory=list, max_length=100)
    timeout_seconds: int = Field(default=10, ge=1)
    expected_status: int = Field(default=200, ge=100, le=599)
    header_name: str | None = Field(default=None, max_length=128)
    header_value: str | None = Field(default=None, max_length=512)
    body_marker: str | None = Field(default=None, max_length=256)
    parameter_name: str | None = Field(default=None, max_length=64)
    reflection_marker: str | None = Field(default=None, max_length=128)


class PoCSourceApplicabilityRequest(BaseModel):
    """Compare explicit source claims with operator-supplied target evidence."""

    source_claims: dict[str, object] = Field(default_factory=dict)
    target_evidence: dict[str, object] = Field(default_factory=dict)


class PoCPublicSourceSearchRequest(BaseModel):
    """Search public GitHub repositories for unverified PoC research leads."""

    cve_ids: list[str] = Field(default_factory=list, max_length=5)
    cwe_ids: list[str] = Field(default_factory=list, max_length=5)
    terms: list[str] = Field(default_factory=list, max_length=5)
    limit: int = Field(default=20, ge=1, le=50)
    timeout_seconds: int = Field(default=10, ge=1, le=20)


class PoCPublicSourceInspectRequest(BaseModel):
    """Inspect one allowlisted public GitHub source without importing or executing it."""

    source_url: str = Field(min_length=1, max_length=2048)
    timeout_seconds: int = Field(default=10, ge=1, le=20)


class PoCPublicSourceImportRequest(BaseModel):
    """Import a public source only after explicit source and license review."""

    source_url: str = Field(min_length=1, max_length=2048)
    title: str = Field(min_length=1, max_length=256)
    purpose: str = Field(min_length=1, max_length=4000)
    author: str = Field(min_length=1, max_length=256)
    poc_type: PoCType
    source_review_acknowledged: bool
    license_reviewed: bool
    expected_source_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    expected_license_spdx_id: str = Field(min_length=1, max_length=128)
    timeout_seconds: int = Field(default=10, ge=1, le=20)
    engagement_id: str | None = Field(default=None, min_length=36, max_length=36)
    finding_id: str | None = Field(default=None, min_length=24, max_length=24)
    cve_ids: list[str] = Field(default_factory=list, max_length=100)
    cwe_ids: list[str] = Field(default_factory=list, max_length=100)


class PoCCreateRequest(BaseModel):
    """Create a PoC definition with its first immutable source revision."""

    title: str = Field(min_length=1, max_length=256)
    purpose: str = Field(min_length=1, max_length=4000)
    origin: PoCOrigin = "user_authored"
    poc_type: PoCType | None = None
    language: str = Field(min_length=1, max_length=64)
    runtime: str | None = Field(default=None, max_length=128)
    source_code: str = Field(min_length=1)
    author: str = Field(min_length=1, max_length=256)
    engagement_id: str | None = Field(default=None, min_length=36, max_length=36)
    finding_id: str | None = Field(default=None, min_length=24, max_length=24)
    cve_ids: list[str] = Field(default_factory=list, max_length=100)
    cwe_ids: list[str] = Field(default_factory=list, max_length=100)
    source_reference: dict[str, object] = Field(default_factory=dict)


class PoCExecutionStartRequest(BaseModel):
    """Explicitly acknowledge risk before starting one validated PoC revision."""

    actor: str = Field(min_length=1, max_length=256)
    idempotency_key: str = Field(min_length=1, max_length=128)
    risk_acknowledged: bool
    acknowledgement_reason: str = Field(min_length=1, max_length=2000)
    revision_number: int | None = Field(default=None, ge=1)
    execution_mode: Literal["operator_mediated", "worker_queued"] = "operator_mediated"
    runtime_command: str | None = Field(default=None, max_length=2048)
    arguments: list[str] = Field(default_factory=list, max_length=256)
    working_directory: str | None = Field(default=None, max_length=4096)
    timeout_seconds: float | None = Field(default=None, gt=0)

    @field_validator("timeout_seconds")
    @classmethod
    def validate_finite_timeout(cls, value: float | None) -> float | None:
        if value is not None and not math.isfinite(value):
            raise ValueError("PoC execution timeout must be finite.")
        return value


class PoCExecutionRunRequest(BaseModel):
    """Run an exact PoC revision through the API and persist its outcome."""

    actor: str = Field(default="operator", min_length=1, max_length=256)
    idempotency_key: str = Field(min_length=1, max_length=128)
    risk_acknowledged: bool
    acknowledgement_reason: str = Field(min_length=1, max_length=2000)
    revision_number: int | None = Field(default=None, ge=1)
    runtime_command: str | None = Field(default=None, max_length=2048)
    arguments: list[str] = Field(default_factory=list, max_length=256)
    working_directory: str | None = Field(default=None, max_length=4096)
    timeout_seconds: float | None = Field(default=None, gt=0)

    @field_validator("timeout_seconds")
    @classmethod
    def validate_finite_timeout(cls, value: float | None) -> float | None:
        if value is not None and not math.isfinite(value):
            raise ValueError("PoC execution timeout must be finite.")
        return value


class PoCExecutionResultRequest(BaseModel):
    """Record the outcome and engagement-scoped evidence from an execution attempt."""

    outcome: Literal["succeeded", "failed", "inconclusive", "cancelled"]
    summary: str = Field(min_length=1, max_length=4000)
    actor: str = Field(min_length=1, max_length=256)
    task_id: str | None = Field(default=None, min_length=36, max_length=36)
    evidence_record_ids: list[str] = Field(default_factory=list, max_length=100)

    @field_validator("evidence_record_ids")
    @classmethod
    def validate_unique_evidence_ids(cls, value: list[str]) -> list[str]:
        normalized = [item.strip() for item in value]
        if any(not item for item in normalized) or len(set(normalized)) != len(normalized):
            raise ValueError("PoC execution evidence IDs must be non-empty and unique.")
        return normalized


class PoCRevisionCreateRequest(BaseModel):
    """Append a new immutable source revision."""

    source_code: str = Field(min_length=1)
    author: str = Field(min_length=1, max_length=256)
    rationale: str = Field(min_length=1, max_length=4000)
    source_reference: dict[str, object] = Field(default_factory=dict)


class RecommendationStatusUpdate(BaseModel):
    """Analyst-selected lifecycle status for a APTT recommendation."""

    status: Literal["suggested", "executed", "inconclusive", "completed"]


class ProjectCreateRequest(BaseModel):
    """Create a persistent project workspace."""

    name: str = Field(min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=2000)


class EngagementCreateRequest(BaseModel):
    """Create an engagement with its own assessment context."""

    name: str = Field(min_length=1, max_length=120)
    objective: str = Field(default="", max_length=2000)
    assessment_profile: Literal["black_box", "gray_box", "white_box", "mixed"] = "black_box"
    operating_mode: Literal["manual", "assisted", "automated"] = "manual"
    scope_mode: Literal["scoped", "unscoped"] = "scoped"
    execution_impact_profile: Literal["passive", "low_impact", "active", "intrusive"] = "passive"
    stealth_strategy: StealthStrategy = Field(default_factory=StealthStrategy)
    scope: dict[str, list[str]] | None = None

 
class EngagementStealthStrategyUpdate(BaseModel):
    """Versioned update to an Engagement's campaign-wide Stealth Strategy."""

    strategy: StealthStrategy
    expected_version: int = Field(ge=1)
    actor: str = Field(min_length=1, max_length=256)
    change_reason: str = Field(min_length=1, max_length=2000)


class EngagementStatusUpdate(BaseModel):
    """Update an engagement lifecycle state."""

    status: Literal["active", "closed", "archived"]


class ProjectStatusUpdate(BaseModel):
    """Update a project lifecycle state."""

    status: Literal["active", "archived"]



class DockerInventoryImportRequest(BaseModel):
    """Import raw Docker Engine inspect output into an engagement."""

    raw_text: str = Field(min_length=1, max_length=2_000_000)
    source_name: str | None = Field(default=None, max_length=256)
    created_by: str = Field(default="operator", min_length=1, max_length=256)


class AssetCreateRequest(BaseModel):
    """Add an asset observation to one engagement."""

    asset_type: AssetType
    value: str = Field(min_length=1, max_length=2048)
    display_name: str | None = Field(default=None, max_length=256)
    source: str = Field(default="manual", min_length=1, max_length=128)
    source_ref: str | None = Field(default=None, max_length=512)
    confidence: AssetConfidence = "medium"
    details: dict[str, object] = Field(default_factory=dict)
    observed_at: datetime | None = None
    created_by: str = Field(default="operator", min_length=1, max_length=256)


class AssetRelationshipCreateRequest(BaseModel):
    """Create an evidence-backed relationship between two engagement assets."""

    source_asset_id: str = Field(min_length=36, max_length=36)
    target_asset_id: str = Field(min_length=36, max_length=36)
    relationship_type: Literal[
        "contains_component", "runs_component", "serves_application",
        "hosts_service", "depends_on", "runs_image", "runs_on_host",
        "has_manifest", "describes_image", "contains_node", "contains_namespace",
        "contains_resource", "owns_workload", "manages_pod", "schedules_pod",
        "selects_pod", "routes_to_pod",
    ]
    source: str = Field(min_length=1, max_length=128)
    source_ref: str = Field(min_length=1, max_length=512)
    confidence: AssetConfidence = "medium"
    evidence: dict[str, object] = Field(default_factory=dict)
    observed_at: datetime | None = None
    created_by: str = Field(default="operator", min_length=1, max_length=256)


class ScopePolicyCreateRequest(BaseModel):
    """Submit one new immutable scope policy version."""

    mode: ScopeMode = ScopeMode.EXPLICIT
    inclusions: tuple[ScopeRule, ...] = ()
    exclusions: tuple[ScopeRule, ...] = ()
    permitted_actions: tuple[ScopeAction, ...]
    valid_from: datetime
    valid_until: datetime
    unrestricted_reason: str | None = Field(default=None, max_length=2000)
    created_by: str = Field(min_length=1, max_length=256)
    change_reason: str = Field(min_length=1, max_length=2000)


class ScopeEvaluationRequest(BaseModel):
    """Request a persisted scope decision for one target and action."""

    target: str = Field(min_length=1, max_length=2048)
    action: ScopeAction
    port: int | None = Field(default=None, ge=1, le=65535)
    protocol: str | None = None
    requested_at: datetime | None = None
    third_party: bool | None = None
    created_by: str = Field(min_length=1, max_length=256)
    task_id: str | None = Field(default=None, max_length=36)


class TaskCreateRequest(BaseModel):
    """Create one idempotent assessment task."""

    task_type: str = Field(min_length=1, max_length=64)
    target: str = Field(min_length=1, max_length=2048)
    action: ScopeAction
    tool_id: str = Field(min_length=1, max_length=128)
    idempotency_key: str = Field(min_length=1, max_length=128)
    created_by: str = Field(min_length=1, max_length=256)
    input_data: dict[str, object] = Field(
        default_factory=dict,
        description=(
            "Task-specific input. Set finding_ids to one or more canonical Finding IDs "
            "when the task is intended to collect evidence for those Findings."
        ),
    )
    approval_required: bool = False
    third_party: bool | None = None
    priority: int = Field(default=50, ge=0, le=100)


class TaskDependencyRequest(BaseModel):
    """Attach prerequisite Tasks to a not-yet-dispatched Task."""

    depends_on_task_ids: list[str] = Field(min_length=1, max_length=100)
    actor: str = Field(min_length=1, max_length=256)


class TaskTransitionRequest(BaseModel):
    """Request one task state transition."""

    action: TaskAction
    actor: str = Field(min_length=1, max_length=256)
    result: dict[str, object] | None = None
    error: str | None = Field(default=None, max_length=8000)
    acknowledge_uncertain: bool = False
    retry_reason: str | None = Field(default=None, max_length=2000)



class CoreEvidenceSourceReference(BaseModel):
    """Reference one immutable, engagement-scoped source record."""

    source_type: Literal[
        "kubernetes_assessment_analysis", "sbom_report_artifact", "network_report_artifact",
        "web_report_artifact", "source_code_report_artifact"
    ]
    source_id: str = Field(min_length=1, max_length=128)


class CoreOperationDagRequest(BaseModel):
    """Select immutable operation plans for an engagement-scoped dependency DAG."""

    plan_ids: list[str] = Field(min_length=1, max_length=100)
    provider_choices: dict[str, str] = Field(default_factory=dict, max_length=100)

    @field_validator("plan_ids")
    @classmethod
    def validate_unique_plan_ids(cls, value: list[str]) -> list[str]:
        normalized = [item.strip() for item in value]
        if any(not item for item in normalized):
            raise ValueError("Operation DAG plan IDs must be non-empty.")
        if len(set(normalized)) != len(normalized):
            raise ValueError("Operation DAG plan IDs must be unique.")
        return normalized


class CoreOperationPlanRequest(BaseModel):
    """Select one Core operation from an arbitrary lifecycle entry point."""

    operation_id: str = Field(min_length=1, max_length=128)
    entry_point: str = Field(min_length=1, max_length=128)
    asset_id: str | None = Field(default=None, min_length=36, max_length=36)
    inputs: dict[str, object] = Field(default_factory=dict)
    source_feedback: dict[str, object] | None = None
    source_cwe_action_id: str | None = Field(default=None, min_length=1, max_length=128)
    # Compatibility labels are not trusted evidence and cannot satisfy prerequisites.
    evidence: list[str] = Field(default_factory=list, max_length=500)
    evidence_sources: list[CoreEvidenceSourceReference] = Field(
        default_factory=list, max_length=100
    )


class CoreTaskArtifactReviewRequest(BaseModel):
    """Record an operator's semantic decision for one immutable Task artifact."""

    decision: Literal["accepted", "rejected"]
    evidence_category: str | None = Field(default=None, min_length=1, max_length=128)
    actor: str = Field(min_length=1, max_length=256)
    rationale: str = Field(min_length=1, max_length=4000)


class CoreOperationTaskHandoffRequest(BaseModel):
    """Explicitly hand one ready Core plan to the normal Task Manager."""

    target: str = Field(min_length=1, max_length=2048)
    tool_id: str = Field(min_length=1, max_length=128)
    idempotency_key: str = Field(min_length=1, max_length=128)
    created_by: str = Field(min_length=1, max_length=256)
    approval_required: bool = False
    third_party: bool | None = None
    priority: int = Field(default=50, ge=0, le=100)


class CoreOperationBatchTaskHandoff(BaseModel):
    """Task creation parameters for one member of a Core operation DAG batch."""

    plan_id: str = Field(min_length=1, max_length=128)
    target: str = Field(min_length=1, max_length=2048)
    tool_id: str = Field(min_length=1, max_length=128)
    idempotency_key: str = Field(min_length=1, max_length=128)
    approval_required: bool = False
    third_party: bool | None = None
    priority: int = Field(default=50, ge=0, le=100)


class CoreOperationBatchHandoffRequest(BaseModel):
    """Publish a complete selected Core operation DAG to Task Manager."""

    tasks: list[CoreOperationBatchTaskHandoff] = Field(min_length=1, max_length=100)
    provider_choices: dict[str, str] = Field(default_factory=dict, max_length=100)
    created_by: str = Field(min_length=1, max_length=256)

    @field_validator("tasks")
    @classmethod
    def validate_unique_batch_plan_ids(
        cls, value: list[CoreOperationBatchTaskHandoff]
    ) -> list[CoreOperationBatchTaskHandoff]:
        plan_ids = [item.plan_id.strip() for item in value]
        if any(not item for item in plan_ids) or len(set(plan_ids)) != len(plan_ids):
            raise ValueError("Batch handoff plan IDs must be non-empty and unique.")
        return value


class CweHypothesisCreateRequest(BaseModel):
    """Create a CWE mapping hypothesis for an engagement finding."""

    cwe_id: str = Field(pattern=r"^CWE-[0-9]+$")
    cwe_name: str = Field(min_length=1, max_length=256)
    cwe_list_version: str | None = Field(
        default=None, max_length=32, pattern=r"^\d+\.\d+(?:\.\d+)?$"
    )
    mapping_source: Literal["scanner", "deterministic", "manual"] = "manual"
    rationale: str = Field(min_length=1, max_length=4000)
    confidence: Literal["low", "medium", "high"] = "low"
    status: Literal[
        "proposed", "needs_evidence", "validated", "rejected", "superseded"
    ] = "proposed"
    evidence_refs: list[str] = Field(default_factory=list, max_length=100)
    contradictory_evidence_refs: list[str] = Field(default_factory=list, max_length=100)
    missing_evidence: list[str] = Field(default_factory=list, max_length=100)
    validation_guidance: list[str] = Field(default_factory=list, max_length=100)
    domain: Literal[
        "web_api", "network", "linux_windows", "identity_ad", "mobile", "wireless",
        "cloud", "containers", "database", "source_code", "iot_firmware",
        "network_appliance", "general",
    ] = "general"
    affected_assets: list[str] = Field(default_factory=list, max_length=100)
    preconditions: list[str] = Field(default_factory=list, max_length=100)
    alternative_explanations: list[str] = Field(default_factory=list, max_length=100)
    created_by: str = Field(default="operator", min_length=1, max_length=256)


class CweHypothesisUpdateRequest(BaseModel):
    """Update a CWE hypothesis classification and its evidence links."""

    status: Literal[
        "proposed", "needs_evidence", "validated", "rejected", "superseded"
    ]
    confidence: Literal["low", "medium", "high"]
    rationale: str = Field(min_length=1, max_length=4000)
    evidence_refs: list[str] = Field(default_factory=list, max_length=100)
    contradictory_evidence_refs: list[str] | None = Field(default=None, max_length=100)
    missing_evidence: list[str] = Field(default_factory=list, max_length=100)
    validation_guidance: list[str] = Field(default_factory=list, max_length=100)
    domain: Literal[
        "web_api", "network", "linux_windows", "identity_ad", "mobile", "wireless",
        "cloud", "containers", "database", "source_code", "iot_firmware",
        "network_appliance", "general",
    ] | None = None
    affected_assets: list[str] | None = Field(default=None, max_length=100)
    preconditions: list[str] | None = Field(default=None, max_length=100)
    alternative_explanations: list[str] | None = Field(default=None, max_length=100)
    actor: str = Field(default="operator", min_length=1, max_length=256)
    note: str | None = Field(default=None, max_length=2000)


class KubernetesInventoryImportRequest(BaseModel):
    """Import a kubectl/API inventory with an explicit operator-supplied cluster identity."""

    raw_text: str = Field(min_length=1, max_length=8_000_000)
    cluster_id: str = Field(min_length=1, max_length=256)
    cluster_name: str | None = Field(default=None, max_length=256)
    source_name: str | None = Field(default=None, max_length=256)
    created_by: str = Field(default="operator", min_length=1, max_length=256)


class KubernetesAssessmentAnalysisRequest(BaseModel):
    """Analyze two Kubernetes snapshots with an explicit audit capture window."""

    previous_raw_text: str = Field(min_length=1, max_length=8_000_000)
    current_raw_text: str = Field(min_length=1, max_length=8_000_000)
    audit_events_raw_text: str = Field(min_length=1, max_length=8_000_000)
    cluster_id: str = Field(min_length=1, max_length=256)
    cluster_name: str | None = Field(default=None, max_length=256)
    previous_captured_at: datetime
    current_captured_at: datetime
    created_by: str = Field(default="operator", min_length=1, max_length=256)



class AttackPathClaimCreateRequest(BaseModel):
    """Declare an immutable ordered Attack Path Claim."""

    source_asset_id: str = Field(min_length=36, max_length=36)
    terminal_asset_id: str = Field(min_length=36, max_length=36)
    relationship_ids: list[str] = Field(min_length=1, max_length=64)
    impact_objective: str = Field(min_length=1, max_length=512)
    created_by: str = Field(default="operator", min_length=1, max_length=256)


class EvidenceRecordCreateRequest(BaseModel):
    """Append one engagement-scoped observation, validation, or contradiction."""

    subject_kind: Literal["asset", "relationship", "finding", "path_claim"]
    subject_id: str = Field(min_length=1, max_length=128)
    evidence_kind: Literal["observation", "validation", "contradiction", "review"]
    outcome: Literal["observed", "validated", "contradicted", "inconclusive"]
    source: str = Field(min_length=1, max_length=128)
    actor: str = Field(default="operator", min_length=1, max_length=256)
    source_version: str | None = Field(default=None, max_length=128)
    task_id: str | None = Field(default=None, min_length=36, max_length=36)
    source_ref: str | None = Field(default=None, max_length=512)
    artifact_id: str | None = Field(default=None, min_length=36, max_length=36)
    artifact_sha256: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    observed_at: datetime | None = None
    context: dict[str, object] = Field(default_factory=dict)
    supersedes_id: str | None = Field(default=None, min_length=36, max_length=36)


class EvidenceGapArtifactAttach(BaseModel):
    """Attach an existing immutable task artifact to an engagement evidence gap."""

    task_id: str = Field(min_length=36, max_length=36)
    artifact_id: str = Field(min_length=36, max_length=36)
    actor: str = Field(default="operator", min_length=1, max_length=256)
    note: str = Field(min_length=1, max_length=2000)


class EvidenceGapStatusUpdate(BaseModel):
    """Append an analyst-reviewed status event for an engagement evidence gap."""

    status: Literal["unresolved", "in_progress", "inconclusive"]
    actor: str = Field(default="operator", min_length=1, max_length=256)
    note: str = Field(min_length=1, max_length=2000)



class ToolProfileUpdateRequest(BaseModel):
    options: dict[str, object] = Field(default_factory=dict)


class ToolPresetSaveRequest(BaseModel):
    name: str = Field(min_length=1, max_length=48)
    options: dict[str, object] = Field(default_factory=dict)
