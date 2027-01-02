"""Normalized scan and research result models."""

from datetime import UTC, datetime
from typing import Literal
from uuid import uuid4

from pydantic import BaseModel, Field

from vre.core.operating import LifecycleEntryPoint, StealthStrategy

MAX_SCAN_INPUT_CHARS = 2_000_000


class ServiceFingerprint(BaseModel):
    host: str
    port: int = Field(ge=1, le=65535)
    protocol: str = "tcp"
    state: str = "open"
    service: str | None = None
    product: str | None = None
    version: str | None = None
    extra_info: str | None = None
    cpe: list[str] = Field(default_factory=list)
    identity_hints: list[str] = Field(default_factory=list)
    source: str = "unknown"


class HostFingerprint(BaseModel):
    """Host-level metadata extracted from scanner output."""

    address: str
    hostname: str | None = None
    status: str = "unknown"
    latency_ms: float | None = None
    mac_address: str | None = None
    mac_vendor: str | None = None
    os_matches: list[str] = Field(default_factory=list)
    uptime: str | None = None
    network_distance: str | None = None
    service_info: str | None = None
    raw: dict[str, object] = Field(default_factory=dict)


class ComponentFingerprint(BaseModel):
    """Normalized software component imported from an SBOM, not a vulnerability finding."""

    bom_ref: str | None = None
    spdx_id: str | None = None
    name: str
    version: str | None = None
    purl: str | None = None
    cpe: list[str] = Field(default_factory=list)
    supplier: str | None = None
    group: str | None = None
    ecosystem: str | None = None
    scope: str | None = None
    licenses: list[str] = Field(default_factory=list)
    hashes: dict[str, str] = Field(default_factory=dict)
    external_references: list[str] = Field(default_factory=list)
    dependencies: list[str] = Field(default_factory=list)
    source_purls: list[str] = Field(default_factory=list)
    source_component_refs: list[str] = Field(default_factory=list)
    source_format: Literal["cyclonedx", "spdx"]
    raw: dict[str, object] = Field(default_factory=dict)


class ScanInput(BaseModel):
    raw_text: str | None = Field(default=None, max_length=MAX_SCAN_INPUT_CHARS)
    format: Literal[
        "auto", "source_code", "nmap", "nmap_xml", "nmap_grepable", "nessus_xml", "zap_xml",
        "nuclei_jsonl", "nuclei_json", "nuclei_text", "sarif", "trivy_json",
        "sqlmap_text", "whatweb_json", "masscan_json", "openvas_xml", "nikto_text",
        "burp_xml", "grype_json", "osv_scanner_json", "cyclonedx_json", "spdx_json", "json",
    ] = "auto"
    source_name: str | None = Field(default=None, max_length=256)


class Finding(BaseModel):
    """Normalized scanner finding; preserves its source and original evidence."""

    source: str
    finding_id: str | None = None
    title: str
    description: str | None = None
    severity: str | None = None
    cvss_score: float | None = None
    host: str | None = None
    port: int | None = Field(default=None, ge=1, le=65535)
    matched_at: str | None = None
    template_id: str | None = None
    matcher_name: str | None = None
    tags: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)
    cve_ids: list[str] = Field(default_factory=list)
    cwe_ids: list[str] = Field(default_factory=list)
    raw: dict[str, object] = Field(default_factory=dict)


class SBOMDocumentMetadata(BaseModel):
    """Document-level SBOM identity and declared subject references."""

    format: Literal["cyclonedx", "spdx"]
    spec_version: str | None = None
    document_id: str | None = None
    document_namespace: str | None = None
    serial_number: str | None = None
    version: int | None = Field(default=None, ge=1)
    name: str | None = None
    created: str | None = None
    creators: list[str] = Field(default_factory=list)
    subject_refs: list[str] = Field(default_factory=list)
    image_digests: list[str] = Field(default_factory=list)
    raw: dict[str, object] = Field(default_factory=dict)


class ParseResult(BaseModel):
    parser: str
    source_content: str | None = Field(default=None, exclude=True, repr=False)
    source_name: str | None = None
    source_sha256: str | None = None
    services: list[ServiceFingerprint]
    hosts: list[HostFingerprint] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    components: list[ComponentFingerprint] = Field(default_factory=list)
    sbom_document: SBOMDocumentMetadata | None = None
    warnings: list[str] = Field(default_factory=list)


class SourceEvidence(BaseModel):
    source: str
    url: str
    retrieved_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    note: str | None = None


class PoCReference(BaseModel):
    source: str
    url: str
    title: str
    description: str | None = None
    confidence: Literal["high", "medium", "low", "unverified"] = "unverified"
    validated: bool = False


class VulnerabilityCandidate(BaseModel):
    cve_id: str
    aliases: list[str] = Field(default_factory=list)
    evidence_confidence_score: int = Field(default=0, ge=0, le=100)
    evidence_confidence_factors: list[str] = Field(default_factory=list)
    description: str = ""
    published: str | None = None
    last_modified: str | None = None
    cvss_score: float | None = None
    cvss_version: str | None = None
    cvss_vector: str | None = None
    severity: str | None = None
    affected: Literal["affected", "not_affected", "unknown"] = "unknown"
    kev: bool = False
    public_poc: bool = False
    poc_validated: bool = False
    poc_references: list[PoCReference] = Field(default_factory=list)
    exploitation_status: Literal["known_exploited", "not_listed", "unknown"] = "unknown"
    confidence: Literal["high", "medium", "low", "unverified"] = "unverified"
    evidence: list[SourceEvidence] = Field(default_factory=list)
    nvd_configurations: list[dict[str, object]] = Field(default_factory=list)


class ComponentAffectedPackage(BaseModel):
    """Bounded OSV package identity and affected-version evidence."""

    ecosystem: str | None = None
    name: str | None = None
    purl: str | None = None
    ranges: list[dict[str, object]] = Field(default_factory=list)
    versions: list[str] = Field(default_factory=list)


class ComponentAdvisory(BaseModel):
    """Ecosystem advisory returned for an exact package URL and version query."""

    source: Literal["OSV", "GitHub Security Advisories"] = "OSV"
    advisory_id: str
    aliases: list[str] = Field(default_factory=list)
    summary: str = ""
    details: str = ""
    published: str | None = None
    modified: str | None = None
    references: list[str] = Field(default_factory=list)
    affected_ranges: list[str] = Field(default_factory=list)
    affected_versions: list[str] = Field(default_factory=list)
    affected_packages: list[ComponentAffectedPackage] = Field(default_factory=list)
    queried_purl: str | None = None
    queried_version: str
    applicability_subject: Literal["component", "source_package"] = "component"
    source_component_ref: str | None = None
    component_applicability: Literal["affected", "not_affected", "unknown"] = "unknown"
    component_applicability_reason: str = ""


class VendorVexEvidence(BaseModel):
    """Exact vendor VEX assertion retained as source evidence, not inferred applicability."""

    source: Literal["Red Hat CSAF VEX"] = "Red Hat CSAF VEX"
    cve_id: str
    status: Literal[
        "fixed", "known_affected", "known_not_affected", "under_investigation"
    ]
    source_url: str
    document_version: str
    canonical_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    product_id: str
    component_product_id: str
    component_purl: str
    product_cpe: str
    vendor_fix_urls: list[str] = Field(default_factory=list)
    package_applicability: Literal["affected", "not_affected", "unknown"] = "unknown"
    package_applicability_reason: str = ""


class ComponentResearch(BaseModel):
    """CVE candidates, ecosystem advisories, and vendor VEX evidence for one SBOM component."""

    component: ComponentFingerprint
    candidates: list[VulnerabilityCandidate] = Field(default_factory=list)
    advisories: list[ComponentAdvisory] = Field(default_factory=list)
    vendor_vex_evidence: list[VendorVexEvidence] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)
    osv_lookup_status: Literal[
        "not_attempted", "completed", "partial", "failed", "deferred"
    ] = "not_attempted"
    ghsa_lookup_status: Literal[
        "not_attempted", "completed", "partial", "failed", "deferred"
    ] = "not_attempted"
    lookup_status: Literal[
        "not_attempted", "completed", "partial", "failed", "deferred"
    ] = "not_attempted"


class ServiceResearch(BaseModel):
    fingerprint: ServiceFingerprint
    candidates: list[VulnerabilityCandidate] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)
    lookup_status: Literal[
        "not_attempted", "completed", "partial", "failed", "deferred"
    ] = "not_attempted"



class EvidenceGapRecord(BaseModel):
    """Canonical unresolved evidence requirement shared by Planner domains."""

    gap_id: str = Field(min_length=1, max_length=64)
    engagement_id: str | None = Field(default=None, min_length=36, max_length=36)
    domain: str = Field(min_length=1, max_length=64)
    source_type: str = Field(min_length=1, max_length=64)
    source_ref: str = Field(min_length=1, max_length=512)
    gap_type: str = Field(min_length=1, max_length=128)
    subject_refs: list[str] = Field(default_factory=list, max_length=100)
    status: Literal["unresolved", "in_progress", "resolved", "inconclusive"] = "unresolved"
    required_evidence: list[str] = Field(default_factory=list, max_length=100)
    conditions: list[str] = Field(default_factory=list, max_length=100)
    provenance: dict[str, object] = Field(default_factory=dict)
    confirmation_status: Literal["not_confirmed"] = "not_confirmed"


class CoverageDimension(BaseModel):
    """Bounded coverage statement for one assessment domain."""

    domain: str = Field(min_length=1, max_length=64)
    status: Literal["not_assessed", "partial", "assessed_with_gaps", "assessed"]
    evidence_record_count: int = Field(default=0, ge=0)
    unresolved_gap_count: int = Field(default=0, ge=0)
    notes: list[str] = Field(default_factory=list, max_length=50)


class CoverageSummary(BaseModel):
    """Engagement-level coverage projection, not a claim of exhaustive testing."""

    dimensions: list[CoverageDimension] = Field(default_factory=list, max_length=100)
    overall_status: Literal["not_assessed", "partial", "assessed_with_gaps", "assessed"]
    assessed_domains: list[str] = Field(default_factory=list, max_length=100)
    domains_with_gaps: list[str] = Field(default_factory=list, max_length=100)
    interpretation: str


class FollowUpRecommendation(BaseModel):
    """Deterministic next-step recommendation derived from an evidence gap."""

    recommendation_id: str
    evidence_gap_id: str | None = Field(default=None, max_length=64)
    source_domain: str | None = Field(default=None, max_length=64)
    source_ref: str | None = Field(default=None, max_length=512)
    reason: str
    target: str
    missing_data: list[str] = Field(default_factory=list)
    objective: str
    tool: str
    command: str
    tool_integration_level: Literal["catalog_only", "command_guidance", "import_only"] | None = None
    tool_executable: bool = False
    execution_profile: Literal["quick_tcp", "service_detection"] | None = None
    tool_selection_reason: str = ""
    tool_constraints: list[str] = Field(default_factory=list)
    knowledge_base_refs: list[str] = Field(default_factory=list)
    expected_evidence: str
    priority: Literal["critical", "high", "medium", "low"] = "medium"
    status: Literal["suggested", "executed", "inconclusive", "completed"] = "suggested"
    next_action: str


class EngagementRecommendationRecord(BaseModel):
    """One canonical recommendation observed across reports in an engagement."""

    engagement_id: str
    recommendation_id: str
    recommendation: FollowUpRecommendation
    first_seen: datetime
    last_seen: datetime
    occurrence_count: int = Field(ge=1)
    last_report_id: int = Field(ge=1)


class ProjectRecord(BaseModel):
    """Persistent container for one assessed product, organization, or environment."""

    project_id: str = Field(default_factory=lambda: str(uuid4()), min_length=36, max_length=36)
    name: str = Field(min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=2000)
    status: Literal["active", "archived"] = "active"
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class EngagementRecord(BaseModel):
    """One authorized assessment campaign within a project."""

    engagement_id: str = Field(default_factory=lambda: str(uuid4()), min_length=36, max_length=36)
    project_id: str = Field(min_length=36, max_length=36)
    name: str = Field(min_length=1, max_length=120)
    objective: str = Field(default="", max_length=2000)
    status: Literal["active", "closed", "archived"] = "active"
    assessment_profile: Literal["black_box", "gray_box", "white_box", "hybrid"] = "black_box"
    operating_mode: Literal["manual", "assisted", "automated"] = "manual"
    scope_mode: Literal["scoped", "unscoped"] = "scoped"
    execution_impact_profile: Literal["passive", "low_impact", "active", "intrusive"] = "passive"
    stealth_strategy: StealthStrategy = Field(default_factory=StealthStrategy)
    stealth_strategy_version: int = Field(default=1, ge=1)
    lifecycle_entry_point: LifecycleEntryPoint = LifecycleEntryPoint.EXTERNAL_RECONNAISSANCE
    active_stage_id: str | None = None
    scope: dict[str, list[str]] | None = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class StealthStrategyEventRecord(BaseModel):
    """Append-only version history for one Engagement Stealth Strategy."""

    event_id: int = Field(ge=1)
    engagement_id: str = Field(min_length=36, max_length=36)
    version: int = Field(ge=1)
    actor: str = Field(min_length=1, max_length=256)
    change_reason: str = Field(min_length=1, max_length=2000)
    previous_strategy: StealthStrategy | None = None
    strategy: StealthStrategy
    created_at: datetime


class ResearchReport(BaseModel):
    source_content: str | None = Field(default=None, exclude=True, repr=False)
    report_id: int | None = Field(default=None, ge=1)
    engagement_id: str | None = Field(default=None, min_length=36, max_length=36)
    origin_task_id: str | None = Field(default=None, min_length=36, max_length=36)
    origin_task_attempt: int | None = Field(default=None, ge=1)
    source_name: str | None = None
    source_sha256: str | None = None
    schema_version: str = "1.0"
    generated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    parser: str
    services: list[ServiceResearch]
    hosts: list[HostFingerprint] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    components: list[ComponentFingerprint] = Field(default_factory=list)
    sbom_document: SBOMDocumentMetadata | None = None
    component_research: list[ComponentResearch] = Field(default_factory=list)
    vulnerabilities: list[VulnerabilityCandidate] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    sources_queried: list[str] = Field(default_factory=list)
    recommendations: list[FollowUpRecommendation] = Field(default_factory=list)
    evidence_gaps: list[EvidenceGapRecord] = Field(default_factory=list)
    coverage: CoverageSummary | None = None

