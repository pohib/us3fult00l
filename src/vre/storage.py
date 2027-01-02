"""PostgreSQL-backed persistent storage for APTT."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from typing import Any, Literal
from urllib.parse import urlsplit
from uuid import uuid4

from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import Connection, Engine, MappingResult

from vre.config import settings
from vre.core.access_context import (
    AccessContextRecord,
    AccessState,
    validate_access_state_transition,
)
from vre.core.assets import (
    AssetObservationRecord,
    AssetRecord,
    AssetRelationshipRecord,
    AssetType,
    normalize_asset_value,
)
from vre.core.attack_graph import AttackGraphProjection, build_attack_graph_projection
from vre.core.attack_paths import (
    AttackPathClaim,
    AttackPathEvaluation,
    evaluate_attack_path,
    evaluate_attack_paths,
)
from vre.core.cwe_records import (
    CweComponentContext,
    CweHypothesisEventRecord,
    CweHypothesisRecord,
    CweHypothesisStatus,
)
from vre.core.evidence import EvidenceRecord, EvidenceSubjectKind
from vre.core.exceptions import ScanParseError
from vre.core.findings import (
    EngagementFindingRecord,
    FindingEventRecord,
    FindingStatus,
    stable_finding_id,
)
from vre.core.models import (
    ComponentFingerprint,
    EngagementRecommendationRecord,
    EngagementRecord,
    Finding,
    ProjectRecord,
    ResearchReport,
    SBOMDocumentMetadata,
    StealthStrategyEventRecord,
)
from vre.core.operating import (
    DispatchState,
    LifecycleEntryPoint,
    StealthStrategy,
    decide_task_dispatch,
)
from vre.core.operation_context import task_target_input_key
from vre.core.runtime_attribution import (
    _derive_runtime_component_attributions_from_verified_sources,
)
from vre.core.scope import (
    ScopeAction,
    ScopeDecision,
    ScopePolicy,
    ScopeRequest,
    evaluate_scope,
    evaluate_unscoped_scope,
)
from vre.core.stage_progress import (
    ASSESSMENT_STAGE_IDS,
    EngagementStageEvent,
    EngagementStageProgress,
    validate_stage_id,
    validate_stage_transition,
)
from vre.core.tasks import (
    TaskAction,
    TaskEventRecord,
    TaskRecord,
    TaskStatus,
    transition_task,
)
from vre.core.timeline import EngagementTimelineEvent
from vre.cwe_intelligence import (
    affected_asset_references,
    alternative_explanations_for_domain,
    classify_cwe_domain,
    extract_component_context,
    extract_cwe_list_version,
    infer_cwe_hypotheses,
    normalize_cwe_id,
)
from vre.input.docker import DockerInventory
from vre.input.docker_image import DockerImageInventory
from vre.input.kubernetes import (
    KubernetesInventory,
    resolve_kubernetes_controller_owner_chains,
)


@lru_cache(maxsize=4)
def _engine_for_url(database_url: str) -> Engine:
    """Create a pooled SQLAlchemy engine for a PostgreSQL URL only."""
    if not database_url.startswith(("postgresql://", "postgresql+psycopg://")):
        raise ValueError(
            "APTT requires PostgreSQL. Set APTT_DATABASE_URL to "
            "postgresql+psycopg://user:password@host:5432/database."
        )
    return create_engine(
        database_url,
        pool_pre_ping=True,
        pool_size=5,
        max_overflow=10,
        pool_recycle=1800,
    )


class _ConnectionAdapter:
    """Small transitional adapter for existing storage queries using qmark binds."""

    def __init__(self, connection: Connection) -> None:
        self._connection = connection

    @staticmethod
    def _prepare(statement: str, parameters: Sequence[Any]) -> tuple[str, dict[str, Any]]:
        # JSONB values are passed as serialized JSON and explicitly cast by PostgreSQL.
        insert_match = re.search(
            r"INSERT\s+INTO\s+\w+\s*\((.*?)\)\s*VALUES\s*\((.*?)\)",
            statement,
            flags=re.IGNORECASE | re.DOTALL,
        )
        if insert_match:
            columns = [item.strip() for item in insert_match.group(1).split(",")]
            values = [item.strip() for item in insert_match.group(2).split(",")]
            for index, column in enumerate(columns):
                if column in {
                    "report_json",
                    "recommendation_json",
                    "scope_json",
                    "scope_policy_json",
                    "scope_request_json",
                    "scope_decision_json",
                    "input_json",
                    "stealth_strategy_json",
                    "result_json",
                    "payload_json",
                    "details_json",
                    "finding_json",
                    "analysis_json",
                    "request_json",
                    "plan_json",
                    "context_json",
                    "evidence_record_ids",
                }:
                    values[index] = f"CAST({values[index]} AS JSONB)"
            statement = (
                statement[: insert_match.start(2)]
                + ", ".join(values)
                + statement[insert_match.end(2) :]
            )
        statement = re.sub(
            r"\b(report_json|recommendation_json|scope_json|stealth_strategy_json|result_json)\s*=\s*\?",
            lambda match: f"{match.group(1)} = CAST(? AS JSONB)",
            statement,
            flags=re.IGNORECASE,
        )
        values: dict[str, Any] = {}
        index = 0

        def replace_placeholder(_: re.Match[str]) -> str:
            nonlocal index
            key = f"p{index}"
            value = parameters[index]
            if isinstance(value, str) and "T" in value:
                try:
                    value = datetime.fromisoformat(value)
                except ValueError:
                    pass
            values[key] = value
            index += 1
            return f":{key}"

        prepared = re.sub(r"\?", replace_placeholder, statement)
        if index != len(parameters):
            raise ValueError(
                f"SQL parameter mismatch: statement expects {index}, got {len(parameters)}"
            )
        return prepared, values

    def execute(
        self, statement: str, parameters: Sequence[Any] = ()
    ) -> MappingResult[Any]:
        prepared, values = self._prepare(statement, parameters)
        return self._connection.execute(text(prepared), values).mappings()


_TASK_DEPENDENCY_GRAPH_LOCK = 728194631


@contextmanager
def _connect() -> Iterator[_ConnectionAdapter]:
    """Open one PostgreSQL transaction; schema changes are managed by Alembic."""
    engine = _engine_for_url(settings.database_url)
    with engine.connect() as connection:
        transaction = connection.begin()
        try:
            yield _ConnectionAdapter(connection)
            transaction.commit()
        except Exception:
            transaction.rollback()
            raise


def verify_database_connection() -> None:
    """Fail startup when PostgreSQL is unavailable or the Alembic schema is missing."""
    engine = _engine_for_url(settings.database_url)
    with engine.connect() as connection:
        connection.execute(text("SELECT 1"))
        inspector = inspect(connection)
        required_tables = {
            "projects",
            "engagements",
            "reports",
            "recommendation_statuses",
            "engagement_recommendation_statuses",
            "engagement_recommendations",
            "scope_policies",
            "scope_decisions",
            "tasks",
            "task_events",
            "task_artifacts",
            "sbom_artifacts",
            "sbom_report_artifacts",
            "report_source_artifacts",
            "container_inventory_artifacts",
            "container_inventory_imports",
            "kubernetes_inventory_imports",
            "kubernetes_assessment_analyses",
            "core_operation_plans",
            "core_task_artifact_reviews",
            "engagement_evidence_gaps",
            "evidence_gap_events",
            "evidence_records",
            "access_contexts",
            "access_context_events",
            "assets",
            "engagement_assets",
            "asset_observations",
            "asset_relationships",
            "engagement_findings",
            "finding_events",
            "cwe_hypotheses",
            "cwe_hypothesis_events",
            "poc_definitions",
            "poc_revisions",
            "poc_validation_runs",
            "poc_execution_attempts",
            "poc_execution_events",
            "poc_execution_evidence",
            "source_cache",
            "alembic_version",
        }
        missing = sorted(table for table in required_tables if not inspector.has_table(table))
        if missing:
            raise RuntimeError(
                "APTT PostgreSQL schema is incomplete; run alembic upgrade head. "
                f"Missing tables: {", ".join(missing)}"
            )

def _json_load(value: Any) -> Any:
    """Accept JSONB-decoded values and serialized legacy payloads."""
    return json.loads(value) if isinstance(value, (str, bytes, bytearray)) else value


def _json_text_sha256(value: Any) -> str:
    """Hash the exact JSONB text representation returned by PostgreSQL."""
    if not isinstance(value, str):
        raise ValueError("PostgreSQL JSONB text representation is unavailable.")
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _host_asset_identity(value: str) -> tuple[AssetType, str]:
    """Resolve scanner host notation to a canonical IP or hostname identity."""
    candidate = value.strip()
    parsed = urlsplit(candidate)
    if parsed.scheme.lower() in {"http", "https"} and parsed.hostname:
        candidate = parsed.hostname
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    try:
        ipaddress.ip_address(candidate)
        asset_type: AssetType = "ip_address"
    except ValueError:
        asset_type = "hostname"
    return asset_type, normalize_asset_value(asset_type, candidate)


def save_scope_policy(
    policy: ScopePolicy, *, created_by: str, change_reason: str
) -> ScopePolicy:
    """Append a new immutable policy version for one active engagement."""
    actor = created_by.strip()
    reason = change_reason.strip()
    if not actor or len(actor) > 256:
        raise ValueError("Scope policy actor must contain 1 to 256 characters.")
    if not reason or len(reason) > 2000:
        raise ValueError("Scope policy change reason must contain 1 to 2000 characters.")
    now = datetime.now(UTC)
    with _connect() as connection:
        engagement = connection.execute(
            "SELECT status FROM engagements WHERE engagement_id = ? FOR UPDATE",
            (policy.engagement_id,),
        ).fetchone()
        if engagement is None or engagement["status"] != "active":
            raise ValueError("Scope policy requires an active engagement.")
        latest = connection.execute(
            "SELECT MAX(version) AS version FROM scope_policies WHERE engagement_id = ?",
            (policy.engagement_id,),
        ).fetchone()
        expected_version = 1 if latest["version"] is None else int(latest["version"]) + 1
        if policy.version != expected_version:
            raise ValueError(
                f"Scope policy version must be {expected_version}; got {policy.version}."
            )
        connection.execute(
            """
            INSERT INTO scope_policies (
                engagement_id, version, scope_policy_json, created_at,
                created_by, change_reason
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                policy.engagement_id,
                policy.version,
                json.dumps(policy.model_dump(mode="json"), ensure_ascii=False),
                now.isoformat(),
                actor,
                reason,
            ),
        )
    return policy


def get_scope_policy(engagement_id: str) -> ScopePolicy | None:
    """Load the newest immutable scope policy snapshot for an engagement."""
    with _connect() as connection:
        row = connection.execute(
            """
            SELECT scope_policy_json FROM scope_policies
            WHERE engagement_id = ? ORDER BY version DESC LIMIT 1
            """,
            (engagement_id,),
        ).fetchone()
    if row is None:
        return None
    return ScopePolicy.model_validate(_json_load(row["scope_policy_json"]))


def list_scope_policy_history(engagement_id: str) -> list[dict[str, Any]]:
    """Return policy versions and their actor/reason metadata in append order."""
    with _connect() as connection:
        rows = connection.execute(
            """
            SELECT version, scope_policy_json, created_at, created_by, change_reason
            FROM scope_policies WHERE engagement_id = ? ORDER BY version
            """,
            (engagement_id,),
        ).fetchall()
    return [
        {
            **dict(row),
            "policy": ScopePolicy.model_validate(_json_load(row["scope_policy_json"])),
        }
        for row in rows
    ]


def record_scope_decision(
    request: ScopeRequest,
    *,
    created_by: str,
    task_id: str | None = None,
) -> ScopeDecision:
    """Re-evaluate against the current policy and append the resulting decision."""
    actor = created_by.strip()
    if not actor or len(actor) > 256:
        raise ValueError("Scope decision actor must contain 1 to 256 characters.")
    if task_id is not None and len(task_id) > 36:
        raise ValueError("Scope decision task ID cannot exceed 36 characters.")
    with _connect() as connection:
        engagement = connection.execute(
            """
            SELECT status, scope_mode, execution_impact_profile
            FROM engagements WHERE engagement_id = ? FOR UPDATE
            """,
            (request.engagement_id,),
        ).fetchone()
        if engagement is None or engagement["status"] != "active":
            raise ValueError("Scope decision requires an active engagement.")
        policy_row = connection.execute(
            """
            SELECT scope_policy_json FROM scope_policies
            WHERE engagement_id = ? ORDER BY version DESC LIMIT 1
            """,
            (request.engagement_id,),
        ).fetchone()
        if engagement["scope_mode"] == "unscoped":
            decision = evaluate_unscoped_scope(request)
        else:
            if policy_row is None:
                decision = ScopeDecision(
                    allowed=False,
                    engagement_id=request.engagement_id,
                    policy_version=None,
                    scope_mode="scoped",
                    target=request.target,
                    action=request.action,
                    matched_rule=None,
                    reason=(
                        "No Scope policy is configured; this advisory decision does not "
                        "block operator-selected execution."
                    ),
                    decided_at=datetime.now(UTC),
                )
            else:
                policy = ScopePolicy.model_validate(
                    _json_load(policy_row["scope_policy_json"])
                )
                decision = evaluate_scope(policy, request)
        connection.execute(
            """
            INSERT INTO scope_decisions (
                decision_id, engagement_id, policy_version, scope_mode, scope_request_json,
                scope_decision_json, task_id, created_at, created_by
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                decision.decision_id,
                decision.engagement_id,
                decision.policy_version,
                decision.scope_mode,
                json.dumps(request.model_dump(mode="json"), ensure_ascii=False),
                json.dumps(decision.model_dump(mode="json"), ensure_ascii=False),
                task_id,
                decision.decided_at.isoformat(),
                actor,
            ),
        )
    return decision


def get_scope_decision(
    engagement_id: str, decision_id: str
) -> dict[str, Any] | None:
    """Load one immutable scope decision and its original request."""
    with _connect() as connection:
        row = connection.execute(
            """
            SELECT decision_id, policy_version, scope_mode, scope_request_json,
                   scope_decision_json, task_id, created_at, created_by
            FROM scope_decisions
            WHERE engagement_id = ? AND decision_id = ?
            """,
            (engagement_id, decision_id),
        ).fetchone()
    if row is None:
        return None
    return {
        **dict(row),
        "request": ScopeRequest.model_validate(_json_load(row["scope_request_json"])),
        "decision": ScopeDecision.model_validate(_json_load(row["scope_decision_json"])),
    }


def list_scope_decisions(
    engagement_id: str, *, task_id: str | None = None, limit: int = 100
) -> list[dict[str, Any]]:
    """Read immutable scope decision history for one engagement."""
    bounded_limit = max(1, min(limit, 500))
    with _connect() as connection:
        if task_id is None:
            rows = connection.execute(
                """
                SELECT decision_id, policy_version, scope_request_json,
                       scope_decision_json, task_id, created_at, created_by
                FROM scope_decisions WHERE engagement_id = ?
                ORDER BY created_at DESC LIMIT ?
                """,
                (engagement_id, bounded_limit),
            ).fetchall()
        else:
            rows = connection.execute(
                """
                SELECT decision_id, policy_version, scope_request_json,
                       scope_decision_json, task_id, created_at, created_by
                FROM scope_decisions WHERE engagement_id = ? AND task_id = ?
                ORDER BY created_at DESC LIMIT ?
                """,
                (engagement_id, task_id, bounded_limit),
            ).fetchall()
    return [
        {
            **dict(row),
            "request": ScopeRequest.model_validate(_json_load(row["scope_request_json"])),
            "decision": ScopeDecision.model_validate(_json_load(row["scope_decision_json"])),
        }
        for row in rows
    ]


def _component_asset_identity(component: Any) -> str:
    """Build a project-scoped identity without conflating package ecosystems or versions."""
    purl = component.purl.strip() if isinstance(component.purl, str) else ""
    version = component.version.strip() if isinstance(component.version, str) else ""
    if purl:
        final_segment = purl.split("?", 1)[0].split("#", 1)[0].rsplit("/", 1)[-1]
        purl_version = final_segment.rsplit("@", 1)[1] if "@" in final_segment else None
        identity = (
            f"{purl}|sbom-version={version}"
            if version and purl_version != version
            else purl
        )
        if len(identity) > 2048:
            return "sbom:sha256:" + hashlib.sha256(identity.encode("utf-8")).hexdigest()
        return identity
    namespace = component.ecosystem or component.source_format
    name = f"{component.group}/{component.name}" if component.group else component.name
    identity = f"sbom:{namespace}:{name}@{version or 'unknown'}"
    if len(identity) > 2048:
        return "sbom:sha256:" + hashlib.sha256(identity.encode("utf-8")).hexdigest()
    return identity



def recompute_runtime_component_attributions(engagement_id: str) -> dict[str, int]:
    """Persist evidence-backed SBOM -> image -> running-container component links.

    The storage layer is the trust boundary for persisted inputs: original SBOM bytes,
    normalized report/document JSON, and normalized Docker inventory artifacts are
    re-hashed before the internal resolver is called. The public resolver continues
    to require and hash the original Docker source text.
    """
    digest_pattern = re.compile(r"^[0-9a-f]{64}$")
    with _connect() as connection:
        engagement = connection.execute(
            "SELECT status FROM engagements WHERE engagement_id = ? FOR UPDATE",
            (engagement_id,),
        ).fetchone()
        if engagement is None:
            raise ValueError(f"Unknown engagement: {engagement_id}")
        if engagement["status"] != "active":
            raise ValueError("Runtime attribution requires an active engagement.")

        sbom_rows = connection.execute(
            """
            SELECT report.id AS report_id, report.engagement_id, report.report_json,
                   report.report_json::text AS report_json_text,
                   link.sha256 AS sbom_sha256, link.normalized_report_sha256,
                   link.document_sha256, link.document_json,
                   link.document_json::text AS document_json_text,
                   artifact.content, artifact.size_bytes
            FROM reports AS report
            JOIN sbom_report_artifacts AS link ON link.report_id = report.id
            JOIN sbom_artifacts AS artifact ON artifact.sha256 = link.sha256
            WHERE report.engagement_id = ?
            ORDER BY report.id, link.sha256
            """,
            (engagement_id,),
        ).fetchall()

        sboms: list[dict[str, Any]] = []
        seen_sboms: set[tuple[str, str, str]] = set()
        for row in sbom_rows:
            raw_content = row["content"]
            if (
                not isinstance(raw_content, (bytes, bytearray, memoryview))
                or len(raw_content) != row["size_bytes"]
                or hashlib.sha256(bytes(raw_content)).hexdigest() != row["sbom_sha256"]
            ):
                raise RuntimeError(
                    "Stored SBOM artifact failed runtime attribution integrity checks."
                )
            # Legacy SBOM rows created before normalized metadata integrity
            # hashes were introduced remain readable but cannot be used for joins.
            if (
                row["normalized_report_sha256"] is None
                or row["document_sha256"] is None
            ):
                continue
            if (
                not isinstance(row["sbom_sha256"], str)
                or not digest_pattern.fullmatch(row["sbom_sha256"])
                or not isinstance(row["normalized_report_sha256"], str)
                or not digest_pattern.fullmatch(row["normalized_report_sha256"])
                or not isinstance(row["document_sha256"], str)
                or not digest_pattern.fullmatch(row["document_sha256"])
                or _json_text_sha256(row["report_json_text"])
                != row["normalized_report_sha256"]
                or _json_text_sha256(row["document_json_text"]) != row["document_sha256"]
            ):
                raise RuntimeError(
                    "Stored SBOM normalized metadata failed runtime attribution integrity checks."
                )
            report_payload = _json_load(row["report_json"])
            document_payload = _json_load(row["document_json"])
            if (
                not isinstance(report_payload, dict)
                or not isinstance(document_payload, dict)
                or report_payload.get("engagement_id") != engagement_id
                or report_payload.get("source_sha256") != row["sbom_sha256"]
            ):
                raise RuntimeError(
                    "Stored SBOM report is not bound to its engagement and source artifact."
                )
            document = SBOMDocumentMetadata.model_validate(document_payload)
            report_document = report_payload.get("sbom_document")
            if (
                not isinstance(report_document, dict)
                or SBOMDocumentMetadata.model_validate(report_document).model_dump(mode="json")
                != document.model_dump(mode="json")
            ):
                raise RuntimeError(
                    "Stored SBOM document metadata does not match its report snapshot."
                )
            components_payload = report_payload.get("components")
            if not isinstance(components_payload, list):
                raise RuntimeError("Stored SBOM component inventory is malformed.")
            components = [
                ComponentFingerprint.model_validate(item)
                for item in components_payload
                if isinstance(item, dict)
            ]
            if len(components) != len(components_payload):
                raise RuntimeError("Stored SBOM component inventory contains invalid records.")
            identity = (
                row["sbom_sha256"],
                row["document_sha256"],
                row["normalized_report_sha256"],
            )
            if identity in seen_sboms:
                continue
            seen_sboms.add(identity)
            sboms.append({
                "report_id": row["report_id"],
                "source_sha256": row["sbom_sha256"],
                "document_sha256": row["document_sha256"],
                "normalized_report_sha256": row["normalized_report_sha256"],
                "document": document,
                "components": components,
            })

        def load_docker_imports(
            *,
            table: str,
            expected_media_type: str,
            count_column: str,
            model_type: type[DockerInventory] | type[DockerImageInventory],
        ) -> list[dict[str, Any]]:
            rows = connection.execute(
                f"""
                SELECT imports.import_id, imports.sha256 AS artifact_sha256,
                       imports.source_sha256, imports.{count_column} AS item_count,
                       imports.imported_at, artifact.media_type, artifact.content,
                       artifact.size_bytes
                FROM {table} AS imports
                JOIN container_inventory_artifacts AS artifact
                  ON artifact.sha256 = imports.sha256
                WHERE imports.engagement_id = ?
                ORDER BY imports.imported_at, imports.import_id
                """,
                (engagement_id,),
            ).fetchall()
            loaded: list[dict[str, Any]] = []
            seen: set[tuple[str, str]] = set()
            for row in rows:
                artifact_content = row["content"]
                if (
                    not isinstance(artifact_content, (bytes, bytearray, memoryview))
                    or len(artifact_content) != row["size_bytes"]
                    or hashlib.sha256(bytes(artifact_content)).hexdigest()
                    != row["artifact_sha256"]
                    or row["media_type"] != expected_media_type
                ):
                    raise RuntimeError("Stored Docker inventory artifact failed integrity checks.")
                if (
                    not isinstance(row["source_sha256"], str)
                    or not digest_pattern.fullmatch(row["source_sha256"])
                    or not isinstance(row["artifact_sha256"], str)
                    or not digest_pattern.fullmatch(row["artifact_sha256"])
                ):
                    raise RuntimeError(
                        "Stored Docker inventory import has an invalid source digest."
                    )
                payload = _json_load(bytes(artifact_content))
                if (
                    not isinstance(payload, dict)
                    or payload.get("source_sha256") != row["source_sha256"]
                ):
                    raise RuntimeError(
                        "Docker inventory artifact is not bound to its import source digest."
                    )
                inventory = model_type.model_validate({**payload, "source_content": ""})
                items = (
                    inventory.containers
                    if isinstance(inventory, DockerInventory)
                    else inventory.images
                )
                if len(items) != row["item_count"]:
                    raise RuntimeError(
                        "Docker inventory item count does not match its import record."
                    )
                identity = (row["source_sha256"], row["artifact_sha256"])
                if identity in seen:
                    continue
                seen.add(identity)
                loaded.append({
                    "import_id": row["import_id"],
                    "source_sha256": row["source_sha256"],
                    "artifact_sha256": row["artifact_sha256"],
                    "imported_at": row["imported_at"],
                    "inventory": inventory,
                })
            return loaded

        image_imports = load_docker_imports(
            table="docker_image_inventory_imports",
            expected_media_type="application/vnd.aptt.docker-image-inventory+json",
            count_column="image_count",
            model_type=DockerImageInventory,
        )
        container_imports = load_docker_imports(
            table="container_inventory_imports",
            expected_media_type="application/vnd.aptt.docker-inventory+json",
            count_column="container_count",
            model_type=DockerInventory,
        )

        asset_rows = connection.execute(
            """
            SELECT asset.asset_id, asset.asset_type, asset.canonical_value
            FROM assets AS asset
            JOIN engagement_assets AS link ON link.asset_id = asset.asset_id
            WHERE link.engagement_id = ?
            """,
            (engagement_id,),
        ).fetchall()
        component_assets = {
            row["canonical_value"]: row["asset_id"]
            for row in asset_rows
            if row["asset_type"] == "software_component"
        }
        container_assets = {
            row["canonical_value"]: row["asset_id"]
            for row in asset_rows
            if row["asset_type"] == "container_instance"
        }

        created = 0
        already_present = 0
        missing_asset_bindings = 0
        for sbom in sboms:
            component_identities = {
                (
                    component.bom_ref or component.spdx_id
                    or "|".join((
                        component.purl or "", component.name, component.version or ""
                    ))
                ): _component_asset_identity(component)
                for component in sbom["components"]
            }
            for image_import in image_imports:
                for container_import in container_imports:
                    attributions = _derive_runtime_component_attributions_from_verified_sources(
                        sbom["document"],
                        sbom["components"],
                        image_import["inventory"],
                        container_import["inventory"],
                        image_inventory_sha256=image_import["source_sha256"],
                        container_inventory_sha256=container_import["source_sha256"],
                    )
                    for attribution in attributions:
                        source_asset_id = container_assets.get(attribution.container_id)
                        component_identity = component_identities.get(
                            attribution.component_ref
                        )
                        target_asset_id = (
                            component_assets.get(component_identity)
                            if component_identity is not None else None
                        )
                        if source_asset_id is None or target_asset_id is None:
                            missing_asset_bindings += 1
                            continue
                        components_sha256 = hashlib.sha256(
                            json.dumps(
                                [
                                    component.model_dump(mode="json")
                                    for component in sbom["components"]
                                ],
                                sort_keys=True,
                                separators=(",", ":"),
                            ).encode("utf-8")
                        ).hexdigest()
                        provenance_key = {
                            "sbom_source_sha256": sbom["source_sha256"],
                            "sbom_document_sha256": sbom["document_sha256"],
                            "sbom_components_sha256": components_sha256,
                            "image_source_sha256": image_import["source_sha256"],
                            "image_artifact_sha256": image_import["artifact_sha256"],
                            "container_source_sha256": container_import["source_sha256"],
                            "container_artifact_sha256": container_import["artifact_sha256"],
                            "container_id": attribution.container_id,
                            "component_ref": attribution.component_ref,
                            "manifest_digest": attribution.manifest_digest,
                        }
                        provenance_digest = hashlib.sha256(
                            json.dumps(
                                provenance_key, sort_keys=True, separators=(",", ":")
                            ).encode("utf-8")
                        ).hexdigest()
                        source_ref = f"runtime-attribution:{provenance_digest}"
                        existing = connection.execute(
                            """
                            SELECT 1 FROM asset_relationships
                            WHERE engagement_id = ? AND source_asset_id = ?
                              AND target_asset_id = ? AND relationship_type = 'runs_component'
                              AND source = 'runtime_attribution' AND source_ref = ?
                            LIMIT 1
                            """,
                            (engagement_id, source_asset_id, target_asset_id, source_ref),
                        ).fetchone()
                        if existing is not None:
                            already_present += 1
                            continue
                        evidence = {
                            "resolver": "sbom_docker_runtime_attribution",
                            "resolver_version": "1",
                            "sbom_report_id": sbom["report_id"],
                            "sbom_source_sha256": sbom["source_sha256"],
                            "sbom_document_sha256": sbom["document_sha256"],
                            "sbom_normalized_report_sha256": sbom["normalized_report_sha256"],
                            "docker_image_import_id": image_import["import_id"],
                            "docker_image_source_sha256": image_import["source_sha256"],
                            "docker_image_artifact_sha256": image_import["artifact_sha256"],
                            "docker_container_import_id": container_import["import_id"],
                            "docker_container_source_sha256": container_import["source_sha256"],
                            "docker_container_artifact_sha256": container_import["artifact_sha256"],
                            "component": {
                                "ref": attribution.component_ref,
                                "name": attribution.component_name,
                                "version": attribution.component_version,
                                "purl": attribution.component_purl,
                            },
                            "manifest_digest": attribution.manifest_digest,
                            "image_config_digest": attribution.image_config_digest,
                            "container_id": attribution.container_id,
                            "evidence_chain": attribution.evidence_chain,
                            "inference": False,
                            "exploitability_confirmed": False,
                        }
                        observed_at = max(
                            image_import["imported_at"], container_import["imported_at"]
                        )
                        connection.execute(
                            """
                            INSERT INTO asset_relationships (
                                relationship_id, engagement_id, source_asset_id, target_asset_id,
                                relationship_type, source, source_ref, confidence, evidence_json,
                                observed_at, created_at, created_by
                            ) VALUES (?, ?, ?, ?, 'runs_component', 'runtime_attribution',
                                      ?, 'high', ?, ?, ?, 'aptt-runtime-attribution')
                            """,
                            (
                                str(uuid4()), engagement_id, source_asset_id, target_asset_id,
                                source_ref, json.dumps(evidence, ensure_ascii=False),
                                observed_at, datetime.now(UTC),
                            ),
                        )
                        created += 1
    return {
        "relationships_created": created,
        "already_present": already_present,
        "missing_asset_bindings": missing_asset_bindings,
    }


def save_report(report: ResearchReport) -> int:
    """Persist a complete report and return its stable local history ID."""
    payload = report.model_dump(mode="json")
    with _connect() as connection:
        if report.engagement_id is not None:
            engagement = connection.execute(
                """
                SELECT e.status AS engagement_status, p.status AS project_status,
                       e.project_id
                FROM engagements AS e
                JOIN projects AS p ON p.project_id = e.project_id
                WHERE e.engagement_id = ?
                """,
                (report.engagement_id,),
            ).fetchone()
            if engagement is None:
                raise ValueError(f"Unknown engagement: {report.engagement_id}")
            if engagement["engagement_status"] != "active":
                raise ValueError("Cannot save a report to a non-active engagement")
            if engagement["project_status"] != "active":
                raise ValueError("Cannot save a report to an archived project")
        cursor = connection.execute(
            """
            INSERT INTO reports (
                created_at, parser, service_count, finding_count,
                vulnerability_count, report_json, engagement_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING id
            """,
            (
                report.generated_at.isoformat(),
                report.parser,
                len(report.services),
                len(report.findings),
                sum(len(item.candidates) for item in report.services)
                + len(report.vulnerabilities),
                json.dumps(payload, ensure_ascii=False),
                report.engagement_id,
            ),
        )
        report_id = int(cursor.fetchone()["id"])
        report.report_id = report_id
        if (
            report.sbom_document is None
            and report.source_content is not None
            and report.source_sha256 is not None
        ):
            source_bytes = report.source_content.encode("utf-8")
            if len(source_bytes) > 64_000_000:
                raise ValueError("Report source content exceeds the 64 MB artifact limit.")
            digest = hashlib.sha256(source_bytes).hexdigest()
            if report.source_sha256 != digest:
                raise ValueError("Report source content does not match the report SHA-256.")
            media_type = (
                "application/xml" if report.parser.endswith("_xml")
                else "application/json"
                if report.parser.endswith("_json") or report.parser == "json"
                else "text/plain"
            )
            connection.execute(
                """
                INSERT INTO report_source_artifacts (
                    report_id, sha256, normalized_report_sha256,
                    media_type, source_name, content, size_bytes, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    report_id, digest, None,
                    media_type, report.source_name, source_bytes,
                    len(source_bytes), datetime.now(UTC).isoformat(),
                ),
            )

        if report.sbom_document is not None and report.source_content is not None:
            source_bytes = report.source_content.encode("utf-8")
            if len(source_bytes) > 64_000_000:
                raise ValueError("SBOM source content exceeds the 64 MB artifact limit.")
            digest = hashlib.sha256(source_bytes).hexdigest()
            if report.source_sha256 != digest:
                raise ValueError("SBOM source content does not match the report SHA-256.")
            media_type = (
                "application/vnd.cyclonedx+json"
                if report.sbom_document.format == "cyclonedx"
                else "application/spdx+json"
            )
            connection.execute(
                "INSERT INTO sbom_artifacts (sha256, media_type, content, size_bytes, created_at) "
                "VALUES (?, ?, ?, ?, ?) ON CONFLICT (sha256) DO NOTHING",
                (
                    digest, media_type, source_bytes, len(source_bytes),
                    datetime.now(UTC).isoformat(),
                ),
            )
            stored = connection.execute(
                "SELECT media_type, size_bytes FROM sbom_artifacts WHERE sha256 = ?",
                (digest,),
            ).fetchone()
            if (
                stored is None
                or stored["size_bytes"] != len(source_bytes)
                or stored["media_type"] != media_type
            ):
                raise RuntimeError("SBOM content-addressed artifact integrity check failed.")
            connection.execute(
                "INSERT INTO sbom_report_artifacts "
                "(report_id, sha256, normalized_report_sha256, document_sha256, "
                "source_name, document_json, created_at) "
                "VALUES (?, ?, NULL, NULL, ?, CAST(? AS JSONB), ?)",
                (
                    report_id, digest, report.source_name,
                    json.dumps(report.sbom_document.model_dump(mode="json"), ensure_ascii=False),
                    datetime.now(UTC).isoformat(),
                ),
            )
            document_row = connection.execute(
                "SELECT document_json::text AS document_json_text "
                "FROM sbom_report_artifacts WHERE report_id = ?",
                (report_id,),
            ).fetchone()
            if document_row is None:
                raise RuntimeError("Persisted SBOM document metadata could not be reloaded.")
            connection.execute(
                "UPDATE sbom_report_artifacts SET document_sha256 = ? WHERE report_id = ?",
                (_json_text_sha256(document_row["document_json_text"]), report_id),
            )

        sbom_asset_id: str | None = None
        if (
            report.engagement_id is not None
            and report.sbom_document is not None
            and report.source_content is not None
            and report.source_sha256 is not None
        ):
            sbom_asset, _ = _persist_asset_observation(
                connection,
                engagement_id=report.engagement_id,
                project_id=engagement["project_id"],
                asset_type="sbom_document",
                canonical_value=f"sbom:sha256:{report.source_sha256}",
                display_name=(
                    report.sbom_document.name or report.source_name or report.source_sha256
                ),
                source="sbom_import",
                source_ref=f"report:{report_id}",
                confidence="high",
                details={
                    "format": report.sbom_document.format,
                    "document_id": report.sbom_document.document_id,
                    "document_namespace": report.sbom_document.document_namespace,
                    "subject_refs": report.sbom_document.subject_refs,
                    "declared_image_digests": report.sbom_document.image_digests,
                    "source_sha256": report.source_sha256,
                },
                observed_at=report.generated_at,
                created_by="sbom_import",
                created_at=report.generated_at,
            )
            sbom_asset_id = sbom_asset.asset_id
            image_rows = connection.execute(
                """
                SELECT a.asset_id, a.canonical_value
                FROM assets AS a
                JOIN engagement_assets AS ea ON ea.asset_id = a.asset_id
                WHERE ea.engagement_id = ? AND a.asset_type = 'oci_image'
                """,
                (report.engagement_id,),
            ).fetchall()
            for declared_digest in report.sbom_document.image_digests:
                if declared_digest.startswith("sha256:"):
                    matching_rows = [
                        row for row in image_rows
                        if row["canonical_value"].endswith("@" + declared_digest)
                    ]
                    match_method = "exact_manifest_digest"
                else:
                    expected_identity = f"oci:{declared_digest}"
                    matching_rows = [
                        row for row in image_rows
                        if row["canonical_value"] == expected_identity
                    ]
                    match_method = "exact_manifest_reference"
                for image_row in matching_rows:
                    connection.execute(
                        """
                        INSERT INTO asset_relationships (
                            relationship_id, engagement_id, source_asset_id, target_asset_id,
                            relationship_type, source, source_ref, confidence, evidence_json,
                            observed_at, created_at, created_by
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            str(uuid4()), report.engagement_id, sbom_asset.asset_id,
                            image_row["asset_id"], "describes_image", "sbom_import",
                            f"report:{report_id}", "high",
                            json.dumps({
                                "sbom_source_sha256": report.source_sha256,
                                "declared_image_digest": declared_digest,
                                "matched_oci_asset": image_row["canonical_value"],
                                "match_method": match_method,
                                "inference": False,
                            }, ensure_ascii=False),
                            report.generated_at, report.generated_at, "sbom_import",
                        ),
                    )
        connection.execute(
            "UPDATE reports SET report_json = ? WHERE id = ?",
            (json.dumps(report.model_dump(mode="json"), ensure_ascii=False), report_id),
        )
        normalized_row = connection.execute(
            "SELECT report_json::text AS report_json_text FROM reports WHERE id = ?",
            (report_id,),
        ).fetchone()
        if normalized_row is None:
            raise RuntimeError("Persisted report JSONB metadata could not be reloaded.")
        normalized_report_sha256 = _json_text_sha256(normalized_row["report_json_text"])
        connection.execute(
            "UPDATE report_source_artifacts SET normalized_report_sha256 = ? WHERE report_id = ?",
            (normalized_report_sha256, report_id),
        )
        connection.execute(
            "UPDATE sbom_report_artifacts SET normalized_report_sha256 = ? WHERE report_id = ?",
            (normalized_report_sha256, report_id),
        )
        if report.engagement_id is not None:
            asset_observations: dict[
                tuple[AssetType, str], dict[str, Any]
            ] = {}
            for host in report.hosts:
                asset_type, canonical_value = _host_asset_identity(host.address)
                asset_observations.setdefault(
                    (asset_type, canonical_value),
                    {"host": None, "services": [], "findings": []},
                )["host"] = host.model_dump(mode="json")
            for service in report.services:
                fingerprint = service.fingerprint
                asset_type, canonical_value = _host_asset_identity(fingerprint.host)
                asset_observations.setdefault(
                    (asset_type, canonical_value),
                    {"host": None, "services": [], "findings": []},
                )["services"].append(fingerprint.model_dump(mode="json"))
            for finding in report.findings:
                observed_target = finding.host or finding.matched_at
                if not isinstance(observed_target, str) or not observed_target.strip():
                    continue
                try:
                    asset_type, canonical_value = _host_asset_identity(observed_target)
                except (TypeError, ValueError):
                    continue
                matched_at_origin = None
                if isinstance(finding.matched_at, str):
                    try:
                        matched_url = urlsplit(finding.matched_at)
                    except ValueError:
                        matched_url = None
                    if (
                        matched_url is not None
                        and matched_url.scheme.lower() in {"http", "https"}
                    ):
                        try:
                            origin_host = matched_url.hostname
                            origin_port = matched_url.port
                        except ValueError:
                            origin_host, origin_port = None, None
                        if origin_host:
                            if ":" in origin_host and not origin_host.startswith("["):
                                origin_host = f"[{origin_host}]"
                            port_suffix = (
                                f":{origin_port}" if origin_port is not None else ""
                            )
                            matched_at_origin = (
                                f"{matched_url.scheme.lower()}://"
                                f"{origin_host}{port_suffix}"
                            )
                finding_reference = {
                    "finding_id": stable_finding_id(finding),
                    "source": finding.source[:128],
                    "title": finding.title[:512],
                    "severity": finding.severity,
                    "port": finding.port,
                    "matched_at_origin": matched_at_origin,
                    "cwe_ids": list(finding.cwe_ids)[:32],
                    "cve_ids": list(finding.cve_ids)[:32],
                }
                asset_details = asset_observations.setdefault(
                    (asset_type, canonical_value),
                    {"host": None, "services": [], "findings": []},
                )
                if not any(
                    item.get("finding_id") == finding_reference["finding_id"]
                    for item in asset_details["findings"]
                    if isinstance(item, dict)
                ):
                    asset_details["findings"].append(finding_reference)
            for (asset_type, canonical_value), details in asset_observations.items():
                host_metadata = details["host"]
                display_name = (
                    host_metadata.get("hostname")
                    if isinstance(host_metadata, dict) else None
                )
                _persist_asset_observation(
                    connection,
                    engagement_id=report.engagement_id,
                    project_id=engagement["project_id"],
                    asset_type=asset_type,
                    canonical_value=canonical_value,
                    display_name=display_name,
                    source=report.parser,
                    source_ref=f"report:{report_id}",
                    confidence="medium",
                    details={
                        **details,
                        "discovery_semantics": "observed_from_scanner_report",
                        "scope_authorization": "not_assessed",
                    },
                    observed_at=report.generated_at,
                    created_by="aptt",
                    created_at=datetime.now(UTC),
                )
            component_research_by_identity: dict[str, list[dict[str, Any]]] = {}
            for research_item in report.component_research:
                identity = _component_asset_identity(research_item.component)
                component_research_by_identity.setdefault(identity, []).append(
                    research_item.model_dump(mode="json")
                )
            component_observations: dict[str, dict[str, Any]] = {}
            for component in report.components:
                identity = _component_asset_identity(component)
                component_observations.setdefault(
                    identity,
                    {
                        "component": component.model_dump(mode="json"),
                        "component_research": component_research_by_identity.get(identity, []),
                    },
                )
            component_asset_ids: dict[str, str] = {}
            component_ref_to_asset_id: dict[str, str] = {}
            for identity, details in component_observations.items():
                component = details["component"]
                asset, _ = _persist_asset_observation(
                    connection,
                    engagement_id=report.engagement_id,
                    project_id=engagement["project_id"],
                    asset_type="software_component",
                    canonical_value=identity,
                    display_name=str(component.get("name") or identity)[:256],
                    source=report.parser,
                    source_ref=f"report:{report_id}",
                    confidence="medium",
                    details=details,
                    observed_at=report.generated_at,
                    created_by="aptt",
                    created_at=datetime.now(UTC),
                )
                component_asset_ids[identity] = asset.asset_id
                if sbom_asset_id is not None:
                    component_references = [
                        reference.strip()
                        for reference in (component.get("bom_ref"), component.get("spdx_id"))
                        if isinstance(reference, str) and reference.strip()
                    ]
                    connection.execute(
                        """
                        INSERT INTO asset_relationships (
                            relationship_id, engagement_id, source_asset_id, target_asset_id,
                            relationship_type, source, source_ref, confidence, evidence_json,
                            observed_at, created_at, created_by
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            str(uuid4()), report.engagement_id, sbom_asset_id,
                            asset.asset_id, "contains_component", "sbom_import",
                            f"report:{report_id}", "high",
                            json.dumps({
                                "sbom_source_sha256": report.source_sha256,
                                "component_identity": identity,
                                "component_name": component.get("name"),
                                "component_version": component.get("version"),
                                "component_purl": component.get("purl"),
                                "component_references": component_references,
                                "relationship_semantics": "declared_sbom_membership",
                                "inference": False,
                            }, ensure_ascii=False),
                            report.generated_at, report.generated_at, "sbom_import",
                        ),
                    )
            for component in report.components:
                identity = _component_asset_identity(component)
                asset_id = component_asset_ids.get(identity)
                if asset_id is None:
                    continue
                for reference in (component.bom_ref, component.spdx_id):
                    if isinstance(reference, str) and reference.strip():
                        component_ref_to_asset_id[reference.strip()] = asset_id

            # Persist only dependency edges explicitly declared by the imported SBOM.
            # Unresolved references are retained on the component observation, not guessed.
            persisted_dependency_edges: set[tuple[str, str, str]] = set()
            for component in report.components:
                source_asset_id = component_asset_ids.get(
                    _component_asset_identity(component)
                )
                if source_asset_id is None:
                    continue
                source_reference = component.bom_ref or component.spdx_id
                for dependency_reference in component.dependencies:
                    target_asset_id = component_ref_to_asset_id.get(dependency_reference)
                    if target_asset_id is None or target_asset_id == source_asset_id:
                        continue
                    edge = (source_asset_id, target_asset_id, dependency_reference)
                    if edge in persisted_dependency_edges:
                        continue
                    persisted_dependency_edges.add(edge)
                    relationship = AssetRelationshipRecord(
                        engagement_id=report.engagement_id,
                        source_asset_id=source_asset_id,
                        target_asset_id=target_asset_id,
                        relationship_type="depends_on",
                        source=report.parser,
                        source_ref=f"report:{report_id}",
                        confidence="medium",
                        evidence={
                            "sbom_format": component.source_format,
                            "source_component_ref": source_reference,
                            "target_component_ref": dependency_reference,
                            "relationship_semantics": "declared_dependency",
                            "inference": False,
                        },
                        observed_at=report.generated_at,
                        created_at=datetime.now(UTC),
                        created_by="aptt",
                    )
                    connection.execute(
                        """
                        INSERT INTO asset_relationships (
                            relationship_id, engagement_id, source_asset_id,
                            target_asset_id, relationship_type, source, source_ref,
                            confidence, evidence_json, observed_at, created_at, created_by
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            relationship.relationship_id,
                            relationship.engagement_id,
                            relationship.source_asset_id,
                            relationship.target_asset_id,
                            relationship.relationship_type,
                            relationship.source,
                            relationship.source_ref,
                            relationship.confidence,
                            json.dumps(relationship.evidence, ensure_ascii=False),
                            relationship.observed_at,
                            relationship.created_at,
                            relationship.created_by,
                        ),
                    )
            unique_findings = {
                stable_finding_id(item): item for item in report.findings
            }
            seen_at = report.generated_at.isoformat()
            for finding_id, finding in unique_findings.items():
                existing = connection.execute(
                    """
                    SELECT status FROM engagement_findings
                    WHERE engagement_id = ? AND finding_id = ?
                    """,
                    (report.engagement_id, finding_id),
                ).fetchone()
                status = existing["status"] if existing is not None else "new"
                connection.execute(
                    """
                    INSERT INTO engagement_findings (
                        engagement_id, finding_id, finding_json, status,
                        first_seen, last_seen, occurrence_count, last_report_id
                    ) VALUES (?, ?, ?, ?, ?, ?, 1, ?)
                    ON CONFLICT (engagement_id, finding_id) DO UPDATE SET
                        finding_json = EXCLUDED.finding_json,
                        status = EXCLUDED.status,
                        last_seen = EXCLUDED.last_seen,
                        occurrence_count = engagement_findings.occurrence_count + 1,
                        last_report_id = EXCLUDED.last_report_id
                    """,
                    (
                        report.engagement_id,
                        finding_id,
                        json.dumps(finding.model_dump(mode="json"), ensure_ascii=False),
                        status,
                        seen_at,
                        seen_at,
                        report_id,
                    ),
                )
                if existing is None:
                    connection.execute(
                        """
                        INSERT INTO finding_events (
                            engagement_id, finding_id, from_status, to_status,
                            actor, note, created_at
                        ) VALUES (?, ?, NULL, 'new', 'aptt', ?, ?)
                        """,
                        (
                            report.engagement_id,
                            finding_id,
                            f"First observed in report #{report_id}",
                            report.generated_at,
                        ),
                    )
                # Persist scanner classifications and deterministic wording hypotheses
                # alongside the normalized finding. These remain low-confidence proposals:
                # scanner labels and text matches are not diagnostic confirmation.
                inferred = {
                    item.cwe_id: item
                    for item in infer_cwe_hypotheses([finding])
                }
                explicit_ids = sorted({
                    normalized
                    for value in finding.cwe_ids
                    if (normalized := normalize_cwe_id(value)) is not None
                })
                hypothesis_ids = sorted(set(explicit_ids) | set(inferred))
                for cwe_id in hypothesis_ids:
                    inferred_item = inferred.get(cwe_id)
                    is_explicit = cwe_id in explicit_ids
                    mapping_source = "scanner" if is_explicit else "deterministic"
                    cwe_list_version = (
                        extract_cwe_list_version(finding)
                        if is_explicit else
                        inferred_item.cwe_list_version if inferred_item is not None else None
                    )
                    cwe_name = (
                        inferred_item.label if inferred_item is not None
                        else f"{cwe_id} (scanner-reported)"
                    )
                    missing_evidence = (
                        list(inferred_item.missing_evidence)
                        if inferred_item is not None
                        else [
                            "Verify the weakness applies to the affected component and "
                            "configuration",
                            "Collect controlled diagnostic evidence before validation",
                        ]
                    )
                    validation_guidance = (
                        [inferred_item.validation_guidance]
                        if inferred_item is not None else []
                    )
                    component_context = extract_component_context(finding)
                    provenance = (
                        list(inferred_item.evidence_provenance)
                        if inferred_item is not None else []
                    )
                    rationale_parts = [
                        (
                            "Imported scanner CWE classification; this is a taxonomy "
                            "mapping, not proof of vulnerability or exploitability."
                            if is_explicit else
                            (
                                "Deterministic structured-evidence indicator; this is an "
                                "unconfirmed CWE hypothesis, not proof of vulnerability "
                                "or exploitability."
                                if inferred_item is not None
                                and any(
                                    item.startswith("raw.")
                                    for item in inferred_item.evidence_provenance
                                )
                                else
                                "Deterministic finding-text indicator; this is an "
                                "unconfirmed CWE hypothesis, not proof of vulnerability "
                                "or exploitability."
                            )
                        )
                    ]
                    hypothesis_domain = (
                        inferred_item.domain
                        if inferred_item is not None
                        else classify_cwe_domain(cwe_id, finding.source)
                    )
                    rationale_parts.extend(provenance)
                    rationale = " ".join(rationale_parts)[:4000]
                    hypothesis_id = str(uuid4())
                    created_at = report.generated_at
                    inserted = connection.execute(
                        """
                        INSERT INTO cwe_hypotheses (
                            hypothesis_id, engagement_id, finding_id, cwe_id, cwe_name,
                            cwe_list_version, mapping_source, rationale, confidence, status,
                            evidence_refs_json, missing_evidence_json,
                            validation_guidance_json, component_context_json,
                            domain, affected_assets_json, preconditions_json,
                            alternative_explanations_json,
                            created_by, created_at, updated_at
                        ) VALUES (
                            ?, ?, ?, ?, ?, ?, ?, ?, 'low', 'proposed',
                            CAST(? AS JSONB), CAST(? AS JSONB), CAST(? AS JSONB),
                            CAST(? AS JSONB), ?, CAST(? AS JSONB), CAST(? AS JSONB),
                            CAST(? AS JSONB), 'aptt', ?, ?
                        )
                        ON CONFLICT (engagement_id, finding_id, cwe_id) DO NOTHING
                        RETURNING hypothesis_id
                        """,
                        (
                            hypothesis_id, report.engagement_id, finding_id, cwe_id,
                            cwe_name, cwe_list_version, mapping_source, rationale,
                            json.dumps([f"report:{report_id}/finding:{finding_id}"]),
                            json.dumps(missing_evidence),
                            json.dumps(validation_guidance),
                            json.dumps(component_context),
                            hypothesis_domain,
                            json.dumps(affected_asset_references(finding)),
                            json.dumps(
                                list(inferred_item.preconditions)
                                if inferred_item is not None else [
                                    "The scanner classification must apply to the active component "
                                    "and execution path.",
                                    "Establish the required attacker capability and environmental "
                                    "prerequisites.",
                                ]
                            ),
                            json.dumps(
                                list(inferred_item.alternative_explanations)
                                if inferred_item is not None
                                else alternative_explanations_for_domain(
                                    classify_cwe_domain(cwe_id, finding.source)
                                )
                            ),
                            created_at, created_at,
                        ),
                    ).fetchone()
                    if inserted is not None:
                        connection.execute(
                            """
                            INSERT INTO cwe_hypothesis_events (
                                hypothesis_id, from_status, to_status, actor, note, created_at
                            ) VALUES (?, NULL, 'proposed', 'aptt', ?, ?)
                            """,
                            (
                                hypothesis_id,
                                "Automatically proposed from imported scanner finding",
                                created_at,
                            ),
                        )
            unique_recommendations = {
                item.recommendation_id: item for item in report.recommendations
            }
            seen_at = report.generated_at.isoformat()
            for recommendation in unique_recommendations.values():
                existing = connection.execute(
                    """
                    SELECT status FROM engagement_recommendations
                    WHERE engagement_id = ? AND recommendation_id = ?
                    """,
                    (report.engagement_id, recommendation.recommendation_id),
                ).fetchone()
                legacy_status = connection.execute(
                    """
                    SELECT status FROM engagement_recommendation_statuses
                    WHERE engagement_id = ? AND recommendation_id = ?
                    """,
                    (report.engagement_id, recommendation.recommendation_id),
                ).fetchone()
                status = (
                    existing["status"] if existing is not None
                    else legacy_status["status"] if legacy_status is not None
                    else recommendation.status
                )
                recommendation_payload = recommendation.model_dump(mode="json")
                recommendation_payload["status"] = status
                connection.execute(
                    """
                    INSERT INTO engagement_recommendations (
                        engagement_id, recommendation_id, recommendation_json,
                        status, first_seen, last_seen, occurrence_count, last_report_id
                    ) VALUES (?, ?, ?, ?, ?, ?, 1, ?)
                    ON CONFLICT(engagement_id, recommendation_id) DO UPDATE SET
                        recommendation_json = excluded.recommendation_json,
                        status = excluded.status,
                        last_seen = excluded.last_seen,
                        occurrence_count = engagement_recommendations.occurrence_count + 1,
                        last_report_id = excluded.last_report_id
                    """,
                    (
                        report.engagement_id,
                        recommendation.recommendation_id,
                        json.dumps(recommendation_payload, ensure_ascii=False),
                        status,
                        seen_at,
                        seen_at,
                        report_id,
                    ),
                )
    if report.engagement_id is not None and report.sbom_document is not None:
        recompute_runtime_component_attributions(report.engagement_id)
    return report_id


def list_reports(
    limit: int = 20, engagement_id: str | None = None
) -> list[dict[str, Any]]:
    """Return newest report summaries, optionally isolated to one engagement."""
    bounded_limit = max(1, min(limit, 200))
    with _connect() as connection:
        if engagement_id is None:
            rows = connection.execute(
                """
                SELECT id, created_at, parser, service_count, finding_count,
                       vulnerability_count, engagement_id
                FROM reports ORDER BY id DESC LIMIT ?
                """,
                (bounded_limit,),
            ).fetchall()
        else:
            rows = connection.execute(
                """
                SELECT id, created_at, parser, service_count, finding_count,
                       vulnerability_count, engagement_id
                FROM reports WHERE engagement_id = ?
                ORDER BY id DESC LIMIT ?
                """,
                (engagement_id, bounded_limit),
            ).fetchall()
    return [dict(row) for row in rows]


def count_engagement_reports(engagement_id: str) -> int:
    """Count all saved scan reports for one engagement without applying UI limits."""
    with _connect() as connection:
        row = connection.execute(
            "SELECT COUNT(*) AS total FROM reports WHERE engagement_id = ?",
            (engagement_id,),
        ).fetchone()
    return int(row["total"])


def get_report(report_id: int) -> ResearchReport | None:
    """Load a previously saved report by its local history ID."""
    with _connect() as connection:
        row = connection.execute(
            "SELECT id, report_json FROM reports WHERE id = ?", (report_id,)
        ).fetchone()
    if row is None:
        return None
    report = ResearchReport.model_validate(_json_load(row["report_json"]))
    if report.report_id is None:
        # Backfill the identifier in memory for reports saved before report_id existed.
        report.report_id = int(row["id"])
    return report



def get_recommendation_statuses(
    recommendation_ids: list[str], engagement_id: str | None = None
) -> dict[str, str]:
    """Return recommendation states globally for legacy reports or per engagement."""
    if not recommendation_ids:
        return {}
    placeholders = ",".join("?" for _ in recommendation_ids)
    with _connect() as connection:
        if engagement_id is None:
            rows = connection.execute(
                "SELECT recommendation_id, status FROM recommendation_statuses "
                f"WHERE recommendation_id IN ({placeholders})",
                recommendation_ids,
            ).fetchall()
        else:
            rows = connection.execute(
                "SELECT recommendation_id, status "
                "FROM engagement_recommendation_statuses "
                f"WHERE engagement_id = ? AND recommendation_id IN ({placeholders})",
                [engagement_id, *recommendation_ids],
            ).fetchall()
            registry_rows = connection.execute(
                "SELECT recommendation_id, status "
                "FROM engagement_recommendations "
                f"WHERE engagement_id = ? AND recommendation_id IN ({placeholders})",
                [engagement_id, *recommendation_ids],
            ).fetchall()
            status_map = {row["recommendation_id"]: row["status"] for row in rows}
            status_map.update(
                {row["recommendation_id"]: row["status"] for row in registry_rows}
            )
            return status_map
    return {row["recommendation_id"]: row["status"] for row in rows}


def update_recommendation_status(
    recommendation_id: str, status: str, engagement_id: str | None = None
) -> None:
    """Persist a recommendation state globally for legacy use or per engagement."""
    allowed = {"suggested", "executed", "inconclusive", "completed"}
    if status not in allowed:
        raise ValueError(f"Unsupported recommendation status: {status}")
    updated_at = datetime.now(UTC).isoformat()
    with _connect() as connection:
        if engagement_id is not None:
            engagement = connection.execute(
                "SELECT status FROM engagements WHERE engagement_id = ?",
                (engagement_id,),
            ).fetchone()
            if engagement is None or engagement["status"] != "active":
                raise ValueError("Engagement was not found or is not active")
        if engagement_id is None:
            connection.execute(
                """
                INSERT INTO recommendation_statuses (
                    recommendation_id, status, updated_at
                ) VALUES (?, ?, ?)
                ON CONFLICT(recommendation_id) DO UPDATE SET
                    status = excluded.status,
                    updated_at = excluded.updated_at
                """,
                (recommendation_id, status, updated_at),
            )
        else:
            connection.execute(
                """
                INSERT INTO engagement_recommendation_statuses (
                    engagement_id, recommendation_id, status, updated_at
                ) VALUES (?, ?, ?, ?)
                ON CONFLICT(engagement_id, recommendation_id) DO UPDATE SET
                    status = excluded.status,
                    updated_at = excluded.updated_at
                """,
                (engagement_id, recommendation_id, status, updated_at),
            )
            registry_row = connection.execute(
                """
                SELECT recommendation_json FROM engagement_recommendations
                WHERE engagement_id = ? AND recommendation_id = ?
                """,
                (engagement_id, recommendation_id),
            ).fetchone()
            if registry_row is not None:
                recommendation_payload = _json_load(registry_row["recommendation_json"])
                recommendation_payload["status"] = status
                connection.execute(
                    """
                    UPDATE engagement_recommendations
                    SET status = ?, recommendation_json = ?
                    WHERE engagement_id = ? AND recommendation_id = ?
                    """,
                    (
                        status,
                        json.dumps(recommendation_payload, ensure_ascii=False),
                        engagement_id,
                        recommendation_id,
                    ),
                )


def recommendation_exists(
    recommendation_id: str, engagement_id: str | None = None
) -> bool:
    """Check the legacy unassigned namespace or one explicit engagement."""
    with _connect() as connection:
        if engagement_id is None:
            rows = connection.execute(
                "SELECT report_json FROM reports WHERE engagement_id IS NULL "
                "ORDER BY id DESC"
            ).fetchall()
        else:
            rows = connection.execute(
                "SELECT report_json FROM reports WHERE engagement_id = ? ORDER BY id DESC",
                (engagement_id,),
            ).fetchall()
    for row in rows:
        payload = _json_load(row["report_json"])
        if any(
            item.get("recommendation_id") == recommendation_id
            for item in payload.get("recommendations", [])
        ):
            return True
    return False


def _persist_asset_observation(
    connection: _ConnectionAdapter,
    *,
    engagement_id: str,
    project_id: str,
    asset_type: AssetType,
    canonical_value: str,
    display_name: str | None,
    source: str,
    source_ref: str | None,
    confidence: str,
    details: dict[str, object],
    observed_at: datetime,
    created_by: str,
    created_at: datetime,
) -> tuple[AssetRecord, AssetObservationRecord]:
    """Persist one asset link and provenance row inside the caller's transaction."""
    asset_row = connection.execute(
        """
        INSERT INTO assets (
            asset_id, project_id, asset_type, canonical_value, display_name,
            created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT (project_id, asset_type, canonical_value)
        DO UPDATE SET
            display_name = COALESCE(assets.display_name, EXCLUDED.display_name),
            updated_at = EXCLUDED.updated_at
        RETURNING *
        """,
        (
            str(uuid4()),
            project_id,
            asset_type,
            canonical_value,
            display_name,
            created_at,
            created_at,
        ),
    ).fetchone()
    if asset_row is None:
        raise RuntimeError("Asset upsert did not return a record.")
    asset = AssetRecord(
        asset_id=asset_row["asset_id"],
        project_id=asset_row["project_id"],
        asset_type=asset_row["asset_type"],
        canonical_value=asset_row["canonical_value"],
        display_name=asset_row["display_name"],
        created_at=asset_row["created_at"],
        updated_at=asset_row["updated_at"],
    )
    connection.execute(
        """
        INSERT INTO engagement_assets (
            engagement_id, asset_id, project_id, first_seen, last_seen, linked_by
        ) VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT (engagement_id, asset_id)
        DO UPDATE SET
            first_seen = LEAST(engagement_assets.first_seen, EXCLUDED.first_seen),
            last_seen = GREATEST(engagement_assets.last_seen, EXCLUDED.last_seen)
        """,
        (
            engagement_id,
            asset.asset_id,
            project_id,
            observed_at,
            observed_at,
            created_by,
        ),
    )
    observation = AssetObservationRecord(
        engagement_id=engagement_id,
        asset_id=asset.asset_id,
        source=source,
        source_ref=source_ref,
        confidence=confidence,
        details=details,
        observed_at=observed_at,
        created_at=created_at,
        created_by=created_by,
    )
    connection.execute(
        """
        INSERT INTO asset_observations (
            observation_id, engagement_id, asset_id, source, source_ref,
            confidence, details_json, observed_at, created_at, created_by
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            observation.observation_id,
            observation.engagement_id,
            observation.asset_id,
            observation.source,
            observation.source_ref,
            observation.confidence,
            json.dumps(observation.details, ensure_ascii=False),
            observation.observed_at,
            observation.created_at,
            observation.created_by,
        ),
    )
    return asset, observation



def add_asset_relationship(
    engagement_id: str,
    source_asset_id: str,
    target_asset_id: str,
    relationship_type: str,
    *,
    source: str,
    source_ref: str,
    confidence: str = "medium",
    evidence: dict[str, object] | None = None,
    observed_at: datetime | None = None,
    created_by: str = "operator",
) -> AssetRelationshipRecord:
    """Append a relationship only when both assets are linked to this engagement."""
    normalized_source = source.strip()
    normalized_ref = source_ref.strip()
    normalized_actor = created_by.strip()
    if not normalized_source or len(normalized_source) > 128:
        raise ValueError("Relationship source must contain 1 to 128 characters.")
    if not normalized_ref or len(normalized_ref) > 512:
        raise ValueError("Relationship source reference must contain 1 to 512 characters.")
    if not normalized_actor or len(normalized_actor) > 256:
        raise ValueError("Relationship actor must contain 1 to 256 characters.")
    if confidence not in {"high", "medium", "low", "unverified"}:
        raise ValueError("Unsupported relationship confidence.")
    allowed_types = {
        "contains_component", "runs_component", "serves_application",
        "hosts_service", "depends_on", "runs_image", "runs_on_host", "has_manifest",
        "describes_image", "contains_node", "contains_namespace", "contains_resource",
        "owns_workload", "manages_pod", "schedules_pod", "selects_pod", "routes_to_pod",
        "resolves_to", "aliases_to", "mail_routes_to", "uses_nameserver",
        "advertises_service",
    }
    if relationship_type not in allowed_types:
        raise ValueError("Unsupported asset relationship type.")
    if source_asset_id == target_asset_id:
        raise ValueError("An asset relationship must connect two distinct assets.")
    timestamp = observed_at or datetime.now(UTC)
    if timestamp.tzinfo is None or timestamp.utcoffset() is None:
        raise ValueError("Relationship timestamp must be timezone-aware.")
    relationship = AssetRelationshipRecord(
        engagement_id=engagement_id,
        source_asset_id=source_asset_id,
        target_asset_id=target_asset_id,
        relationship_type=relationship_type,
        source=normalized_source,
        source_ref=normalized_ref,
        confidence=confidence,
        evidence=evidence or {},
        observed_at=timestamp,
        created_at=datetime.now(UTC),
        created_by=normalized_actor,
    )
    with _connect() as connection:
        engagement = connection.execute(
            "SELECT status, project_id FROM engagements WHERE engagement_id = ?",
            (engagement_id,),
        ).fetchone()
        if engagement is None or engagement["status"] != "active":
            raise ValueError("Asset relationships require an active engagement.")
        rows = connection.execute(
            """
            SELECT a.asset_id, a.project_id
            FROM assets a
            JOIN engagement_assets ea ON ea.asset_id = a.asset_id
            WHERE ea.engagement_id = ? AND a.asset_id IN (?, ?)
            """,
            (engagement_id, source_asset_id, target_asset_id),
        ).fetchall()
        linked = {row["asset_id"]: row["project_id"] for row in rows}
        if set(linked) != {source_asset_id, target_asset_id}:
            raise ValueError("Both relationship assets must be linked to this engagement.")
        if any(project_id != engagement["project_id"] for project_id in linked.values()):
            raise ValueError("Relationship assets must belong to the engagement project.")
        connection.execute(
            """
            INSERT INTO asset_relationships (
                relationship_id, engagement_id, source_asset_id, target_asset_id,
                relationship_type, source, source_ref, confidence, evidence_json,
                observed_at, created_at, created_by
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                relationship.relationship_id, relationship.engagement_id,
                relationship.source_asset_id, relationship.target_asset_id,
                relationship.relationship_type, relationship.source,
                relationship.source_ref, relationship.confidence,
                json.dumps(relationship.evidence, ensure_ascii=False),
                relationship.observed_at, relationship.created_at,
                relationship.created_by,
            ),
        )
    return relationship


def list_asset_relationships(
    engagement_id: str, *, asset_id: str | None = None
) -> list[AssetRelationshipRecord]:
    """List only relationships belonging to the selected engagement."""
    with _connect() as connection:
        if asset_id is None:
            rows = connection.execute(
                """
                SELECT relationship_id, engagement_id, source_asset_id, target_asset_id,
                       relationship_type, source, source_ref, confidence, evidence_json,
                       observed_at, created_at, created_by
                FROM asset_relationships
                WHERE engagement_id = ?
                ORDER BY observed_at DESC, created_at DESC
                """,
                (engagement_id,),
            ).fetchall()
        else:
            rows = connection.execute(
                """
                SELECT relationship_id, engagement_id, source_asset_id, target_asset_id,
                       relationship_type, source, source_ref, confidence, evidence_json,
                       observed_at, created_at, created_by
                FROM asset_relationships
                WHERE engagement_id = ?
                  AND (source_asset_id = ? OR target_asset_id = ?)
                ORDER BY observed_at DESC, created_at DESC
                """,
                (engagement_id, asset_id, asset_id),
            ).fetchall()
    return [
        AssetRelationshipRecord(
            relationship_id=row["relationship_id"],
            engagement_id=row["engagement_id"],
            source_asset_id=row["source_asset_id"],
            target_asset_id=row["target_asset_id"],
            relationship_type=row["relationship_type"],
            source=row["source"],
            source_ref=row["source_ref"],
            confidence=row["confidence"],
            evidence=_json_load(row["evidence_json"]),
            observed_at=row["observed_at"],
            created_at=row["created_at"],
            created_by=row["created_by"],
        )
        for row in rows
    ]


def add_asset_observation(
    engagement_id: str,
    asset_type: AssetType,
    value: str,
    *,
    display_name: str | None = None,
    source: str = "manual",
    source_ref: str | None = None,
    confidence: str = "medium",
    details: dict[str, object] | None = None,
    observed_at: datetime | None = None,
    created_by: str = "operator",
) -> tuple[AssetRecord, AssetObservationRecord]:
    """Upsert a project identity, link it to one engagement, and append provenance."""
    canonical_value = normalize_asset_value(asset_type, value)
    normalized_source = source.strip()
    normalized_actor = created_by.strip()
    normalized_display_name = display_name.strip() if display_name is not None else None
    if normalized_display_name == "":
        raise ValueError("Asset display name cannot be empty.")
    if not normalized_source or len(normalized_source) > 128:
        raise ValueError("Asset source must contain 1 to 128 characters.")
    if not normalized_actor or len(normalized_actor) > 256:
        raise ValueError("Asset actor must contain 1 to 256 characters.")
    if source_ref is not None and len(source_ref) > 512:
        raise ValueError("Asset source reference cannot exceed 512 characters.")
    if confidence not in {"high", "medium", "low", "unverified"}:
        raise ValueError("Unsupported asset confidence.")
    timestamp = observed_at or datetime.now(UTC)
    if timestamp.tzinfo is None or timestamp.utcoffset() is None:
        raise ValueError("Asset observation timestamp must be timezone-aware.")
    now = datetime.now(UTC)
    with _connect() as connection:
        engagement = connection.execute(
            "SELECT project_id, status FROM engagements WHERE engagement_id = ?",
            (engagement_id,),
        ).fetchone()
        if engagement is None:
            raise ValueError(f"Unknown engagement: {engagement_id}")
        if engagement["status"] != "active":
            raise ValueError("Cannot add an asset to a non-active engagement.")
        return _persist_asset_observation(
            connection,
            engagement_id=engagement_id,
            project_id=engagement["project_id"],
            asset_type=asset_type,
            canonical_value=canonical_value,
            display_name=normalized_display_name,
            source=normalized_source,
            source_ref=source_ref,
            confidence=confidence,
            details=details or {},
            observed_at=timestamp,
            created_by=normalized_actor,
            created_at=now,
        )



def import_docker_inventory(
    engagement_id: str,
    inventory: DockerInventory,
    *,
    source_name: str | None = None,
    created_by: str = "operator",
) -> dict[str, object]:
    """Persist Docker inspect provenance, container/image identities, and explicit links."""
    source_content = inventory.source_content.encode("utf-8")
    source_sha256 = hashlib.sha256(source_content).hexdigest()
    if source_sha256 != inventory.source_sha256:
        raise ValueError("Docker inventory source SHA-256 does not match its original content.")
    normalized_actor = created_by.strip()
    normalized_source_name = source_name.strip() if source_name is not None else None
    if not normalized_actor or len(normalized_actor) > 256:
        raise ValueError("Inventory actor must contain 1 to 256 characters.")
    if normalized_source_name == "":
        raise ValueError("Inventory source name cannot be empty.")
    if normalized_source_name is not None and len(normalized_source_name) > 256:
        raise ValueError("Inventory source name cannot exceed 256 characters.")

    # Docker inspect can contain credentials; persist only normalized redacted evidence.
    artifact_content = inventory.model_dump_json().encode("utf-8")
    artifact_sha256 = hashlib.sha256(artifact_content).hexdigest()
    imported_at = datetime.now(UTC)
    import_id = str(uuid4())
    asset_count = 0
    relationship_count = 0
    imported_containers: list[dict[str, object]] = []
    with _connect() as connection:
        engagement = connection.execute(
            "SELECT project_id, status FROM engagements WHERE engagement_id = ?",
            (engagement_id,),
        ).fetchone()
        if engagement is None:
            raise ValueError(f"Unknown engagement: {engagement_id}")
        if engagement["status"] != "active":
            raise ValueError("Cannot import Docker inventory into a non-active engagement.")

        connection.execute(
            """
            INSERT INTO container_inventory_artifacts (
                sha256, media_type, content, size_bytes, created_at
            ) VALUES (?, ?, ?, ?, ?)
            ON CONFLICT (sha256) DO NOTHING
            """,
            (
                artifact_sha256,
                "application/vnd.aptt.docker-inventory+json",
                artifact_content,
                len(artifact_content),
                imported_at,
            ),
        )
        artifact = connection.execute(
            "SELECT media_type, size_bytes, content FROM container_inventory_artifacts "
            "WHERE sha256 = ?",
            (artifact_sha256,),
        ).fetchone()
        if (
            artifact is None
            or artifact["media_type"] != "application/vnd.aptt.docker-inventory+json"
            or artifact["size_bytes"] != len(artifact_content)
            or bytes(artifact["content"]) != artifact_content
        ):
            raise ValueError("Existing Docker inventory artifact failed content integrity checks.")
        connection.execute(
            """
            INSERT INTO container_inventory_imports (
                import_id, engagement_id, sha256, source_sha256, source_name, container_count,
                created_by, imported_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                import_id, engagement_id, artifact_sha256, source_sha256,
                normalized_source_name, len(inventory.containers), normalized_actor, imported_at,
            ),
        )

        def persist_edge(
            source_asset: AssetRecord,
            target_asset: AssetRecord,
            relationship_type: str,
            source_ref: str,
            evidence: dict[str, object],
        ) -> None:
            nonlocal relationship_count
            connection.execute(
                """
                INSERT INTO asset_relationships (
                    relationship_id, engagement_id, source_asset_id, target_asset_id,
                    relationship_type, source, source_ref, confidence, evidence_json,
                    observed_at, created_at, created_by
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(uuid4()), engagement_id, source_asset.asset_id, target_asset.asset_id,
                    relationship_type, "docker_inspect", source_ref, "high",
                    json.dumps(evidence, ensure_ascii=False), imported_at, imported_at,
                    normalized_actor,
                ),
            )
            relationship_count += 1

        for item in inventory.containers:
            source_ref = f"container-inventory:{import_id}:{item.container_id}"
            details = item.model_dump(mode="json")
            container_asset, _ = _persist_asset_observation(
                connection,
                engagement_id=engagement_id,
                project_id=engagement["project_id"],
                asset_type="container_instance",
                canonical_value=item.container_id,
                display_name=item.name,
                source="docker_inspect",
                source_ref=source_ref,
                confidence="high",
                details=details,
                observed_at=imported_at,
                created_by=normalized_actor,
                created_at=imported_at,
            )
            asset_count += 1
            container_result: dict[str, object] = {
                "container_id": item.container_id,
                "container_asset_id": container_asset.asset_id,
                "image_asset_id": None,
                "host_asset_id": None,
            }

            if item.image_config_digest is not None:
                image_identity = f"docker-image-config:{item.image_config_digest}"
                image_asset, _ = _persist_asset_observation(
                    connection,
                    engagement_id=engagement_id,
                    project_id=engagement["project_id"],
                    asset_type="container_image",
                    canonical_value=image_identity,
                    display_name=item.requested_image_reference or item.image_config_digest,
                    source="docker_inspect",
                    source_ref=source_ref,
                    confidence="high",
                    details={
                        "digest": item.image_config_digest,
                        "digest_kind": "docker_image_config_id",
                        "requested_image_reference": item.requested_image_reference,
                        "platform": item.platform,
                    },
                    observed_at=imported_at,
                    created_by=normalized_actor,
                    created_at=imported_at,
                )
                asset_count += 1
                persist_edge(
                    container_asset,
                    image_asset,
                    "runs_image",
                    source_ref,
                    {
                        "docker_inspect_field": "Image",
                        "image_id_kind": "docker_image_config_id",
                        "image_config_digest": item.image_config_digest,
                        "requested_image_reference": item.requested_image_reference,
                        "inference": False,
                    },
                )
                container_result["image_asset_id"] = image_asset.asset_id

            if item.explicit_host_id is not None:
                host_identity = f"docker-host:{item.explicit_host_id}"
                host_asset, _ = _persist_asset_observation(
                    connection,
                    engagement_id=engagement_id,
                    project_id=engagement["project_id"],
                    asset_type="host",
                    canonical_value=host_identity,
                    display_name=item.explicit_host_id,
                    source="docker_inspect_label",
                    source_ref=source_ref,
                    confidence="high",
                    details={
                        "identity_source": "explicit_label",
                        "label": "aptt.host.id",
                    },
                    observed_at=imported_at,
                    created_by=normalized_actor,
                    created_at=imported_at,
                )
                asset_count += 1
                persist_edge(
                    container_asset,
                    host_asset,
                    "runs_on_host",
                    source_ref,
                    {
                        "docker_inspect_label": "aptt.host.id",
                        "explicit_host_id": item.explicit_host_id,
                        "inference": False,
                    },
                )
                container_result["host_asset_id"] = host_asset.asset_id
            imported_containers.append(container_result)

    runtime_attribution = recompute_runtime_component_attributions(engagement_id)
    return {
        "import_id": import_id,
        "engagement_id": engagement_id,
        "source_sha256": source_sha256,
        "artifact_sha256": artifact_sha256,
        "source_name": normalized_source_name,
        "runtime_attributions_created": runtime_attribution["relationships_created"],
        "container_count": len(inventory.containers),
        "asset_observations": asset_count,
        "relationships_created": relationship_count,
        "containers": imported_containers,
        "warnings": inventory.warnings,
        "imported_at": imported_at.isoformat(),
    }



def import_docker_image_inventory(
    engagement_id: str,
    inventory: DockerImageInventory,
    *,
    source_name: str | None = None,
    created_by: str = "operator",
) -> dict[str, object]:
    """Persist Docker image config IDs and exact OCI RepoDigest mappings."""
    source_content = inventory.source_content.encode("utf-8")
    source_sha256 = hashlib.sha256(source_content).hexdigest()
    if source_sha256 != inventory.source_sha256:
        raise ValueError(
            "Docker image inventory source SHA-256 does not match its original content."
        )
    actor = created_by.strip()
    normalized_source = source_name.strip() if source_name is not None else None
    if not actor or len(actor) > 256:
        raise ValueError("Inventory actor must contain 1 to 256 characters.")
    if normalized_source == "" or (normalized_source is not None and len(normalized_source) > 256):
        raise ValueError("Inventory source name must contain 1 to 256 characters.")
    artifact_content = inventory.model_dump_json().encode("utf-8")
    artifact_sha256 = hashlib.sha256(artifact_content).hexdigest()
    imported_at = datetime.now(UTC)
    import_id = str(uuid4())
    asset_count = 0
    relationship_count = 0
    imported_images: list[dict[str, object]] = []

    with _connect() as connection:
        engagement = connection.execute(
            "SELECT project_id, status FROM engagements WHERE engagement_id = ?",
            (engagement_id,),
        ).fetchone()
        if engagement is None:
            raise ValueError(f"Unknown engagement: {engagement_id}")
        if engagement["status"] != "active":
            raise ValueError("Cannot import Docker image inventory into a non-active engagement.")
        connection.execute(
            """
            INSERT INTO container_inventory_artifacts (
                sha256, media_type, content, size_bytes, created_at
            ) VALUES (?, ?, ?, ?, ?)
            ON CONFLICT (sha256) DO NOTHING
            """,
            (
                artifact_sha256, "application/vnd.aptt.docker-image-inventory+json",
                artifact_content, len(artifact_content), imported_at,
            ),
        )
        artifact = connection.execute(
            "SELECT media_type, size_bytes, content FROM container_inventory_artifacts "
            "WHERE sha256 = ?",
            (artifact_sha256,),
        ).fetchone()
        if (
            artifact is None
            or artifact["media_type"] != "application/vnd.aptt.docker-image-inventory+json"
            or artifact["size_bytes"] != len(artifact_content)
            or bytes(artifact["content"]) != artifact_content
        ):
            raise ValueError("Existing Docker image artifact failed content integrity checks.")
        connection.execute(
            """
            INSERT INTO docker_image_inventory_imports (
                import_id, engagement_id, sha256, source_sha256, source_name, image_count,
                created_by, imported_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                import_id, engagement_id, artifact_sha256, source_sha256, normalized_source,
                len(inventory.images), actor, imported_at,
            ),
        )
        for item in inventory.images:
            source_ref = f"docker-image-inventory:{import_id}:{item.image_config_digest}"
            config_asset, _ = _persist_asset_observation(
                connection,
                engagement_id=engagement_id,
                project_id=engagement["project_id"],
                asset_type="container_image",
                canonical_value=f"docker-image-config:{item.image_config_digest}",
                display_name=item.repo_tags[0] if item.repo_tags else item.image_config_digest,
                source="docker_image_inspect",
                source_ref=source_ref,
                confidence="high",
                details=item.model_dump(mode="json"),
                observed_at=imported_at,
                created_by=actor,
                created_at=imported_at,
            )
            asset_count += 1
            manifest_ids: list[str] = []
            for repo_digest in item.repo_digests:
                manifest_asset, _ = _persist_asset_observation(
                    connection,
                    engagement_id=engagement_id,
                    project_id=engagement["project_id"],
                    asset_type="oci_image",
                    canonical_value=f"oci:{repo_digest}",
                    display_name=repo_digest,
                    source="docker_image_inspect",
                    source_ref=source_ref,
                    confidence="high",
                    details={
                        "manifest_digest_reference": repo_digest,
                        "digest_kind": "oci_manifest_digest",
                        "repo_tags": item.repo_tags,
                        "image_config_digest": item.image_config_digest,
                    },
                    observed_at=imported_at,
                    created_by=actor,
                    created_at=imported_at,
                )
                asset_count += 1
                evidence = {
                    "docker_image_inspect_fields": ["Id", "RepoDigests"],
                    "image_config_digest": item.image_config_digest,
                    "manifest_digest_reference": repo_digest,
                    "identity_mapping": "explicit_same_image_inspect_record",
                    "inference": False,
                }
                connection.execute(
                    """
                    INSERT INTO asset_relationships (
                        relationship_id, engagement_id, source_asset_id, target_asset_id,
                        relationship_type, source, source_ref, confidence, evidence_json,
                        observed_at, created_at, created_by
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        str(uuid4()), engagement_id, config_asset.asset_id,
                        manifest_asset.asset_id, "has_manifest", "docker_image_inspect",
                        source_ref, "high", json.dumps(evidence, ensure_ascii=False),
                        imported_at, imported_at, actor,
                    ),
                )
                relationship_count += 1
                manifest_ids.append(manifest_asset.asset_id)
            imported_images.append({
                "image_config_digest": item.image_config_digest,
                "config_asset_id": config_asset.asset_id,
                "manifest_asset_ids": manifest_ids,
            })

    runtime_attribution = recompute_runtime_component_attributions(engagement_id)
    return {
        "import_id": import_id,
        "engagement_id": engagement_id,
        "source_sha256": source_sha256,
        "artifact_sha256": artifact_sha256,
        "source_name": normalized_source,
        "runtime_attributions_created": runtime_attribution["relationships_created"],
        "image_count": len(inventory.images),
        "asset_observations": asset_count,
        "relationships_created": relationship_count,
        "images": imported_images,
        "warnings": inventory.warnings,
        "imported_at": imported_at.isoformat(),
    }



def import_kubernetes_inventory(
    engagement_id: str,
    inventory: KubernetesInventory,
    *,
    source_name: str | None = None,
    created_by: str = "operator",
) -> dict[str, object]:
    """Persist Kubernetes objects under an explicit cluster identity and provenance."""
    source_bytes = inventory.source_content.encode("utf-8")
    source_sha256 = hashlib.sha256(source_bytes).hexdigest()
    if source_sha256 != inventory.source_sha256:
        raise ValueError("Kubernetes inventory source SHA-256 does not match original content.")
    actor = created_by.strip()
    normalized_source = source_name.strip() if source_name is not None else None
    if not actor or len(actor) > 256:
        raise ValueError("Inventory actor must contain 1 to 256 characters.")
    if normalized_source == "" or (normalized_source is not None and len(normalized_source) > 256):
        raise ValueError("Inventory source name must contain 1 to 256 characters.")
    if not inventory.cluster_id.strip() or len(inventory.cluster_id) > 256:
        raise ValueError("Kubernetes cluster identity must contain 1 to 256 characters.")

    artifact_content = inventory.model_dump_json().encode("utf-8")
    artifact_sha256 = hashlib.sha256(artifact_content).hexdigest()
    imported_at = datetime.now(UTC)
    import_id = str(uuid4())
    asset_count = 0
    relationship_count = 0
    imported_objects: list[dict[str, object]] = []
    with _connect() as connection:
        engagement = connection.execute(
            "SELECT project_id, status FROM engagements WHERE engagement_id = ?",
            (engagement_id,),
        ).fetchone()
        if engagement is None:
            raise ValueError(f"Unknown engagement: {engagement_id}")
        if engagement["status"] != "active":
            raise ValueError("Cannot import Kubernetes inventory into a non-active engagement.")

        media_type = "application/vnd.aptt.kubernetes-inventory+json"
        connection.execute(
            """
            INSERT INTO container_inventory_artifacts (
                sha256, media_type, content, size_bytes, created_at
            ) VALUES (?, ?, ?, ?, ?)
            ON CONFLICT (sha256) DO NOTHING
            """,
            (artifact_sha256, media_type, artifact_content, len(artifact_content), imported_at),
        )
        artifact = connection.execute(
            "SELECT media_type, size_bytes, content FROM container_inventory_artifacts "
            "WHERE sha256 = ?",
            (artifact_sha256,),
        ).fetchone()
        if (
            artifact is None or artifact["media_type"] != media_type
            or artifact["size_bytes"] != len(artifact_content)
            or bytes(artifact["content"]) != artifact_content
        ):
            raise ValueError("Existing Kubernetes inventory artifact failed integrity checks.")
        connection.execute(
            """
            INSERT INTO kubernetes_inventory_imports (
                import_id, engagement_id, sha256, source_sha256, source_name,
                cluster_id, object_count, created_by, imported_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                import_id, engagement_id, artifact_sha256, source_sha256, normalized_source,
                inventory.cluster_id, len(inventory.objects), actor, imported_at,
            ),
        )

        def persist_edge(
            source_asset: AssetRecord,
            target_asset: AssetRecord,
            relationship_type: str,
            source_ref: str,
            evidence: dict[str, object],
        ) -> None:
            nonlocal relationship_count
            connection.execute(
                """
                INSERT INTO asset_relationships (
                    relationship_id, engagement_id, source_asset_id, target_asset_id,
                    relationship_type, source, source_ref, confidence, evidence_json,
                    observed_at, created_at, created_by
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(uuid4()), engagement_id, source_asset.asset_id, target_asset.asset_id,
                    relationship_type, "kubernetes_api_inventory", source_ref, "high",
                    json.dumps(evidence, ensure_ascii=False), imported_at, imported_at, actor,
                ),
            )
            relationship_count += 1

        cluster_asset, _ = _persist_asset_observation(
            connection,
            engagement_id=engagement_id,
            project_id=engagement["project_id"],
            asset_type="k8s_cluster",
            canonical_value=f"k8s-cluster:{inventory.cluster_id}",
            display_name=inventory.cluster_name or inventory.cluster_id,
            source="kubernetes_api_inventory",
            source_ref=f"kubernetes-inventory:{import_id}:cluster",
            confidence="high",
            details={
                "cluster_id": inventory.cluster_id,
                "cluster_name": inventory.cluster_name,
                "source_sha256": source_sha256,
            },
            observed_at=imported_at,
            created_by=actor,
            created_at=imported_at,
        )
        asset_count += 1

        assets_by_uid: dict[str, AssetRecord] = {}
        assets_by_kind_name: dict[tuple[str, str, str | None], AssetRecord] = {}
        asset_type_by_kind = {
            "Node": "k8s_node",
            "Namespace": "k8s_namespace",
            "Deployment": "k8s_workload",
            "StatefulSet": "k8s_workload",
            "DaemonSet": "k8s_workload",
            "Job": "k8s_workload",
            "CronJob": "k8s_workload",
            "ReplicaSet": "k8s_workload",
            "Pod": "k8s_pod",
            "Service": "k8s_service",
            "Role": "k8s_rbac_role",
            "ClusterRole": "k8s_rbac_role",
            "RoleBinding": "k8s_rbac_binding",
            "ClusterRoleBinding": "k8s_rbac_binding",
            "ServiceAccount": "k8s_service_account",
        }
        for item in inventory.objects:
            asset_type = asset_type_by_kind.get(item.kind)
            if asset_type is None:
                continue
            canonical = f"k8s:{inventory.cluster_id}:{item.uid}"
            display_name = (
                f"{item.namespace}/{item.name}" if item.namespace else item.name
            )
            details = item.model_dump(mode="json")
            details.update({
                "cluster_id": inventory.cluster_id,
                "api_identity": {"kind": item.kind, "uid": item.uid},
            })
            asset, _ = _persist_asset_observation(
                connection,
                engagement_id=engagement_id,
                project_id=engagement["project_id"],
                asset_type=asset_type,
                canonical_value=canonical,
                display_name=display_name,
                source="kubernetes_api_inventory",
                source_ref=f"kubernetes-inventory:{import_id}:{item.uid}",
                confidence="high",
                details=details,
                observed_at=imported_at,
                created_by=actor,
                created_at=imported_at,
            )
            assets_by_uid[item.uid] = asset
            assets_by_kind_name[(item.kind, item.name, item.namespace)] = asset
            asset_count += 1
            imported_objects.append({
                "kind": item.kind,
                "uid": item.uid,
                "asset_id": asset.asset_id,
            })

        # RBAC subjects are explicit API references. User/Group principals are
        # represented as identities, not treated as authenticated or compromised accounts.
        for binding in (
            item for item in inventory.objects
            if item.kind in {"RoleBinding", "ClusterRoleBinding"}
        ):
            binding_asset = assets_by_uid.get(binding.uid)
            if binding_asset is None:
                continue
            role = binding.role_ref
            role_namespace = None if role.get("kind") == "ClusterRole" else binding.namespace
            role_asset = assets_by_kind_name.get(
                (role.get("kind", ""), role.get("name", ""), role_namespace)
            )
            if role_asset is not None:
                persist_edge(
                    binding_asset, role_asset, "grants_role",
                    f"kubernetes-inventory:{import_id}:{binding.uid}",
                    {"role_ref": role, "binding_uid": binding.uid, "inference": False},
                )
            for subject in binding.rbac_subjects:
                subject_kind = subject["kind"]
                subject_namespace = (
                    subject.get("namespace") or binding.namespace
                    if subject_kind == "ServiceAccount" else None
                )
                if subject_kind == "ServiceAccount":
                    subject_asset = assets_by_kind_name.get(
                        ("ServiceAccount", subject["name"], subject_namespace)
                    )
                else:
                    principal_namespace = subject.get("namespace", "")
                    principal_key = (
                        f"k8s-principal:{inventory.cluster_id}:{subject_kind}:"
                        f"{principal_namespace}:{subject['name']}"
                    )
                    subject_asset, _ = _persist_asset_observation(
                        connection,
                        engagement_id=engagement_id,
                        project_id=engagement["project_id"],
                        asset_type="k8s_principal",
                        canonical_value=principal_key,
                        display_name=f"{subject_kind}:{subject['name']}",
                        source="kubernetes_api_inventory",
                        source_ref=f"kubernetes-inventory:{import_id}:principal:{binding.uid}:{subject_kind}:{subject['name']}",
                        confidence="high",
                        details={
                            "principal_kind": subject_kind,
                            "name": subject["name"],
                            "namespace": subject.get("namespace"),
                            "cluster_id": inventory.cluster_id,
                        },
                        observed_at=imported_at,
                        created_by=actor,
                        created_at=imported_at,
                    )
                    asset_count += 1
                if subject_asset is not None:
                    persist_edge(
                        binding_asset, subject_asset, "binds_subject",
                        f"kubernetes-inventory:{import_id}:{binding.uid}",
                        {"subject": subject, "binding_uid": binding.uid, "inference": False},
                    )

        # Pod serviceAccountName is an explicit workload identity assignment.
        for pod in (item for item in inventory.objects if item.kind == "Pod"):
            pod_asset = assets_by_uid.get(pod.uid)
            account_name = pod.spec.get("serviceAccountName")
            if pod_asset is None or not isinstance(account_name, str):
                continue
            account_asset = assets_by_kind_name.get(
                ("ServiceAccount", account_name, pod.namespace)
            )
            if account_asset is not None:
                persist_edge(
                    pod_asset, account_asset, "uses_service_account",
                    f"kubernetes-inventory:{import_id}:{pod.uid}",
                    {
                        "pod_service_account_name": account_name,
                        "pod_namespace": pod.namespace,
                        "inference": False,
                    },
                )

        # Cluster and namespace containment are based on explicit object namespace identity.
        for item in inventory.objects:
            asset = assets_by_uid.get(item.uid)
            if asset is None:
                continue
            source_ref = f"kubernetes-inventory:{import_id}:{item.uid}"
            if item.kind in {"Node", "Namespace"}:
                persist_edge(
                    cluster_asset, asset,
                    "contains_node" if item.kind == "Node" else "contains_namespace",
                    source_ref,
                    {
                        "cluster_id": inventory.cluster_id,
                        "object_kind": item.kind,
                        "object_uid": item.uid,
                        "inference": False,
                    },
                )
            elif item.namespace:
                namespace_asset = assets_by_kind_name.get(("Namespace", item.namespace, None))
                if namespace_asset is not None:
                    persist_edge(
                        namespace_asset, asset, "contains_resource", source_ref,
                        {
                            "metadata_namespace": item.namespace,
                            "object_kind": item.kind,
                            "object_uid": item.uid,
                            "inference": False,
                        },
                    )

        # Persist only unambiguous controller ownership. Non-controller ownerReferences
        # are not workload-management edges; ambiguous/missing chains remain unlinked.
        controller_chains = resolve_kubernetes_controller_owner_chains(inventory)
        for item in inventory.objects:
            chain = controller_chains.get(item.uid, ())
            if not chain:
                continue
            owner_item = chain[0]
            child_asset = assets_by_uid.get(item.uid)
            owner_asset = assets_by_uid.get(owner_item.uid)
            if child_asset is None or owner_asset is None:
                continue
            workload_kinds = {
                "Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "ReplicaSet"
            }
            if owner_item.kind in workload_kinds and item.kind in workload_kinds:
                edge_type = "owns_workload"
            elif owner_item.kind in workload_kinds and item.kind == "Pod":
                edge_type = "manages_pod"
            else:
                continue
            persist_edge(
                owner_asset, child_asset, edge_type,
                f"kubernetes-inventory:{import_id}:{item.uid}",
                {
                    "owner_reference": {
                        "uid": owner_item.uid,
                        "kind": owner_item.kind,
                        "name": owner_item.name,
                        "controller": "true",
                    },
                    "child_uid": item.uid,
                    "child_kind": item.kind,
                    "inference": False,
                    "resolution": "unique_controller_uid_kind_name_namespace",
                },
            )

        nodes_by_name = {
            item.name: assets_by_uid[item.uid]
            for item in inventory.objects
            if item.kind == "Node" and item.uid in assets_by_uid
        }
        pods_by_uid = {
            item.uid: item for item in inventory.objects if item.kind == "Pod"
        }
        for pod in pods_by_uid.values():
            pod_asset = assets_by_uid.get(pod.uid)
            node_name = pod.spec.get("nodeName")
            if pod_asset is not None and isinstance(node_name, str):
                node_asset = nodes_by_name.get(node_name)
                if node_asset is not None:
                    persist_edge(
                        node_asset, pod_asset, "schedules_pod",
                        f"kubernetes-inventory:{import_id}:{pod.uid}",
                        {
                            "pod_spec_nodeName": node_name,
                            "pod_uid": pod.uid,
                            "inference": False,
                        },
                    )

        # Service selectors are declared routing intent, not proof of traffic or reachability.
        services = [item for item in inventory.objects if item.kind == "Service"]
        for service in services:
            service_asset = assets_by_uid.get(service.uid)
            if service_asset is None or not service.selector:
                continue
            for pod in pods_by_uid.values():
                if pod.namespace != service.namespace:
                    continue
                if all(pod.labels.get(key) == value for key, value in service.selector.items()):
                    pod_asset = assets_by_uid.get(pod.uid)
                    if pod_asset is not None:
                        persist_edge(
                            service_asset, pod_asset, "selects_pod",
                            f"kubernetes-inventory:{import_id}:{service.uid}",
                            {
                                "selector": service.selector,
                                "matched_pod_labels": {
                                    key: pod.labels.get(key) for key in service.selector
                                },
                                "semantics": "declared_selector_match_not_traffic_confirmation",
                                "inference": False,
                            },
                        )

        # EndpointSlice targetRefs provide stronger runtime endpoint evidence.
        service_by_namespace_name = {
            (item.namespace, item.name): assets_by_uid[item.uid]
            for item in services if item.uid in assets_by_uid
        }
        for endpoint_slice in (
            item for item in inventory.objects if item.kind == "EndpointSlice"
        ):
            service_asset = service_by_namespace_name.get(
                (endpoint_slice.namespace, endpoint_slice.endpoint_service_name)
            )
            if service_asset is None:
                continue
            for pod_uid in endpoint_slice.endpoint_pod_uids:
                pod_asset = assets_by_uid.get(pod_uid)
                if pod_asset is None:
                    continue
                persist_edge(
                    service_asset, pod_asset, "routes_to_pod",
                    f"kubernetes-inventory:{import_id}:{endpoint_slice.uid}",
                    {
                        "endpoint_slice_uid": endpoint_slice.uid,
                        "target_ref_uid": pod_uid,
                        "service_name": endpoint_slice.endpoint_service_name,
                        "inference": False,
                    },
                )

        # Only immutable imageID references establish runtime image identity.
        from vre.input.oci import parse_oci_image_reference
        oci_rows = connection.execute(
            """
            SELECT a.asset_id, a.canonical_value
            FROM assets AS a
            JOIN engagement_assets AS ea ON ea.asset_id = a.asset_id
            WHERE ea.engagement_id = ? AND a.asset_type = 'oci_image'
            """,
            (engagement_id,),
        ).fetchall()
        oci_assets = {
            row["canonical_value"]: row["asset_id"] for row in oci_rows
        }
        for pod in pods_by_uid.values():
            pod_asset = assets_by_uid.get(pod.uid)
            if pod_asset is None:
                continue
            for container in pod.containers:
                image_id = container.image_id
                if not image_id:
                    continue
                normalized_image_id = image_id
                for prefix in ("docker-pullable://", "containerd://", "cri-o://", "docker://"):
                    if normalized_image_id.startswith(prefix):
                        normalized_image_id = normalized_image_id[len(prefix):]
                        break
                try:
                    parsed_image = parse_oci_image_reference(
                        normalized_image_id, require_digest=True
                    )
                except ScanParseError:
                    continue
                if parsed_image.tag is not None or parsed_image.canonical_digest_reference is None:
                    continue
                image_asset_id = oci_assets.get(f"oci:{parsed_image.canonical_digest_reference}")
                if image_asset_id is None:
                    continue
                image_asset = connection.execute(
                    "SELECT * FROM assets WHERE asset_id = ?", (image_asset_id,)
                ).fetchone()
                if image_asset is None:
                    continue
                image_record = AssetRecord(
                    asset_id=image_asset["asset_id"],
                    project_id=image_asset["project_id"],
                    asset_type=image_asset["asset_type"],
                    canonical_value=image_asset["canonical_value"],
                    display_name=image_asset["display_name"],
                    created_at=image_asset["created_at"],
                    updated_at=image_asset["updated_at"],
                )
                persist_edge(
                    pod_asset, image_record, "runs_image",
                    f"kubernetes-inventory:{import_id}:{pod.uid}",
                    {
                        "container_name": container.name,
                        "runtime_image_id": image_id,
                        "matched_oci_reference": parsed_image.canonical_digest_reference,
                        "match_method": "exact_manifest_digest_reference",
                        "inference": False,
                    },
                )

    return {
        "import_id": import_id,
        "engagement_id": engagement_id,
        "cluster_id": inventory.cluster_id,
        "cluster_name": inventory.cluster_name,
        "source_sha256": source_sha256,
        "artifact_sha256": artifact_sha256,
        "source_name": normalized_source,
        "object_count": len(inventory.objects),
        "asset_observations": asset_count,
        "relationships_created": relationship_count,
        "objects": imported_objects,
        "warnings": inventory.warnings,
        "imported_at": imported_at.isoformat(),
    }


def list_assets(engagement_id: str) -> list[dict[str, Any]]:
    """List only assets explicitly linked to the selected engagement."""
    with _connect() as connection:
        rows = connection.execute(
            """
            SELECT a.*, ea.first_seen, ea.last_seen,
                   COUNT(o.observation_id) AS observation_count,
                   MAX(o.observed_at) AS latest_observed_at
            FROM engagement_assets ea
            JOIN assets a ON a.asset_id = ea.asset_id
            LEFT JOIN asset_observations o
              ON o.engagement_id = ea.engagement_id AND o.asset_id = ea.asset_id
            WHERE ea.engagement_id = ?
            GROUP BY a.asset_id, ea.first_seen, ea.last_seen
            ORDER BY ea.last_seen DESC, a.asset_type, a.canonical_value
            """,
            (engagement_id,),
        ).fetchall()
    return [
        {
            "asset": AssetRecord(
                asset_id=row["asset_id"],
                project_id=row["project_id"],
                asset_type=row["asset_type"],
                canonical_value=row["canonical_value"],
                display_name=row["display_name"],
                created_at=row["created_at"],
                updated_at=row["updated_at"],
            ),
            "first_seen": row["first_seen"],
            "last_seen": row["last_seen"],
            "observation_count": row["observation_count"],
            "latest_observed_at": row["latest_observed_at"],
        }
        for row in rows
    ]


def list_asset_observations(
    asset_id: str, engagement_id: str
) -> list[AssetObservationRecord]:
    """Return provenance observations only from the selected engagement."""
    with _connect() as connection:
        rows = connection.execute(
            """
            SELECT observation_id, engagement_id, asset_id, source, source_ref,
                   confidence, details_json, observed_at, created_at, created_by
            FROM asset_observations
            WHERE asset_id = ? AND engagement_id = ?
            ORDER BY observed_at DESC, created_at DESC
            """,
            (asset_id, engagement_id),
        ).fetchall()
    return [
        AssetObservationRecord(
            observation_id=row["observation_id"],
            engagement_id=row["engagement_id"],
            asset_id=row["asset_id"],
            source=row["source"],
            source_ref=row["source_ref"],
            confidence=row["confidence"],
            details=_json_load(row["details_json"]),
            observed_at=row["observed_at"],
            created_at=row["created_at"],
            created_by=row["created_by"],
        )
        for row in rows
    ]


def list_engagement_asset_observations(
    engagement_id: str,
) -> list[AssetObservationRecord]:
    """Return all provenance observations for assets linked to one Engagement."""
    with _connect() as connection:
        rows = connection.execute(
            """
            SELECT observation_id, engagement_id, asset_id, source, source_ref,
                   confidence, details_json, observed_at, created_at, created_by
            FROM asset_observations
            WHERE engagement_id = ?
            ORDER BY observed_at DESC, created_at DESC, observation_id
            """,
            (engagement_id,),
        ).fetchall()
    return [
        AssetObservationRecord(
            observation_id=row["observation_id"],
            engagement_id=row["engagement_id"],
            asset_id=row["asset_id"],
            source=row["source"],
            source_ref=row["source_ref"],
            confidence=row["confidence"],
            details=_json_load(row["details_json"]),
            observed_at=row["observed_at"],
            created_at=row["created_at"],
            created_by=row["created_by"],
        )
        for row in rows
    ]


def get_asset(asset_id: str, engagement_id: str) -> dict[str, Any] | None:
    """Load an asset only through an explicit engagement association."""
    with _connect() as connection:
        row = connection.execute(
            """
            SELECT a.*, ea.first_seen, ea.last_seen,
                   COUNT(o.observation_id) AS observation_count,
                   MAX(o.observed_at) AS latest_observed_at
            FROM engagement_assets ea
            JOIN assets a ON a.asset_id = ea.asset_id
            LEFT JOIN asset_observations o
              ON o.engagement_id = ea.engagement_id AND o.asset_id = ea.asset_id
            WHERE ea.engagement_id = ? AND ea.asset_id = ?
            GROUP BY a.asset_id, ea.first_seen, ea.last_seen
            """,
            (engagement_id, asset_id),
        ).fetchone()
    if row is None:
        return None
    return {
        "asset": AssetRecord(
            asset_id=row["asset_id"],
            project_id=row["project_id"],
            asset_type=row["asset_type"],
            canonical_value=row["canonical_value"],
            display_name=row["display_name"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        ),
        "first_seen": row["first_seen"],
        "last_seen": row["last_seen"],
        "observation_count": row["observation_count"],
        "latest_observed_at": row["latest_observed_at"],
    }


def create_project(name: str, description: str | None = None) -> ProjectRecord:
    """Create a project record with a stable UUID."""
    normalized_name = name.strip()
    if not normalized_name:
        raise ValueError("Project name cannot be empty")
    now = datetime.now(UTC)
    project = ProjectRecord(
        project_id=str(uuid4()),
        name=normalized_name,
        description=description.strip() if description else None,
        created_at=now,
        updated_at=now,
    )
    with _connect() as connection:
        connection.execute(
            """
            INSERT INTO projects (
                project_id, name, description, status, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                project.project_id,
                project.name,
                project.description,
                project.status,
                project.created_at.isoformat(),
                project.updated_at.isoformat(),
            ),
        )
    return project


def update_project(
    project_id: str,
    name: str,
    description: str | None = None,
) -> ProjectRecord:
    """Update editable project metadata while preserving its lifecycle state."""
    existing = get_project(project_id)
    if existing is None:
        raise ValueError(f"Unknown project: {project_id}")
    if existing.status != "active":
        raise ValueError("Archived projects are read-only")
    now = datetime.now(UTC)
    updated = ProjectRecord.model_validate(
        {
            **existing.model_dump(mode="python"),
            "name": name.strip(),
            "description": description.strip() if description else None,
            "updated_at": now,
        }
    )
    with _connect() as connection:
        current = connection.execute(
            "SELECT status FROM projects WHERE project_id = ?",
            (project_id,),
        ).fetchone()
        if current is None:
            raise ValueError(f"Unknown project: {project_id}")
        if current["status"] != "active":
            raise ValueError("Archived projects are read-only")
        connection.execute(
            "UPDATE projects SET name = ?, description = ?, updated_at = ? "
            "WHERE project_id = ?",
            (
                updated.name,
                updated.description,
                now.isoformat(),
                project_id,
            ),
        )
    return updated


def get_project(project_id: str) -> ProjectRecord | None:
    """Load one project by its stable identifier."""
    with _connect() as connection:
        row = connection.execute(
            "SELECT * FROM projects WHERE project_id = ?", (project_id,)
        ).fetchone()
    if row is None:
        return None
    return ProjectRecord(
        **{
            **dict(row),
            "created_at": row["created_at"].isoformat(),
            "updated_at": row["updated_at"],
        }
    )


def list_projects() -> list[ProjectRecord]:
    """List projects newest first."""
    with _connect() as connection:
        rows = connection.execute(
            "SELECT * FROM projects ORDER BY created_at DESC"
        ).fetchall()
    return [
        ProjectRecord(
            **{
                **dict(row),
                "created_at": row["created_at"],
                "updated_at": row["updated_at"],
            }
        )
        for row in rows
    ]


def create_engagement(
    project_id: str,
    name: str,
    objective: str = "",
    assessment_profile: Literal["black_box", "gray_box", "white_box", "hybrid"] = "black_box",
    operating_mode: Literal["manual", "assisted", "automated"] = "manual",
    scope_mode: Literal["scoped", "unscoped"] = "scoped",
    execution_impact_profile: Literal["passive", "low_impact", "active", "intrusive"] = "passive",
    stealth_strategy: StealthStrategy | dict[str, object] | None = None,
    scope: dict[str, list[str]] | None = None,
    lifecycle_entry_point: LifecycleEntryPoint | str = LifecycleEntryPoint.EXTERNAL_RECONNAISSANCE,
) -> EngagementRecord:
    """Create an engagement under an existing, active project."""
    project = get_project(project_id)
    if project is None:
        raise ValueError(f"Unknown project: {project_id}")
    if project.status != "active":
        raise ValueError("Cannot create an engagement in an archived project")
    normalized_name = name.strip()
    if not normalized_name:
        raise ValueError("Engagement name cannot be empty")
    now = datetime.now(UTC)
    engagement = EngagementRecord(
        engagement_id=str(uuid4()),
        project_id=project_id,
        name=normalized_name,
        objective=objective.strip(),
        assessment_profile=assessment_profile,
        operating_mode=operating_mode,
        scope_mode=scope_mode,
        execution_impact_profile=execution_impact_profile,
        stealth_strategy=(
            stealth_strategy
            if isinstance(stealth_strategy, StealthStrategy)
            else StealthStrategy.model_validate(stealth_strategy or {})
        ),
        lifecycle_entry_point=LifecycleEntryPoint(lifecycle_entry_point),
        scope=scope,
        created_at=now,
        updated_at=now,
    )
    with _connect() as connection:
        connection.execute(
            """
            INSERT INTO engagements (
                engagement_id, project_id, name, objective, status,
                assessment_profile, operating_mode, scope_mode, execution_impact_profile,
                stealth_strategy_json, stealth_strategy_version, lifecycle_entry_point,
                scope_json, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                engagement.engagement_id,
                engagement.project_id,
                engagement.name,
                engagement.objective,
                engagement.status,
                engagement.assessment_profile,
                engagement.operating_mode,
                engagement.scope_mode,
                engagement.execution_impact_profile,
                json.dumps(
                    engagement.stealth_strategy.model_dump(mode="json"),
                    ensure_ascii=False,
                ),
                engagement.stealth_strategy_version,
                engagement.lifecycle_entry_point.value,
                json.dumps(engagement.scope, ensure_ascii=False)
                if engagement.scope is not None else None,
                engagement.created_at.isoformat(),
                engagement.updated_at.isoformat(),
            ),
        )
    with _connect() as connection:
        connection.execute(
            """
            INSERT INTO engagement_stealth_strategy_events (
                engagement_id, version, actor, change_reason,
                previous_strategy_json, strategy_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                engagement.engagement_id,
                engagement.stealth_strategy_version,
                "operator",
                "Initial campaign strategy",
                None,
                json.dumps(
                    engagement.stealth_strategy.model_dump(mode="json"),
                    ensure_ascii=False,
                ),
                now.isoformat(),
            ),
        )
    return engagement


def get_engagement(engagement_id: str) -> EngagementRecord | None:
    """Load an engagement and its declared context."""
    with _connect() as connection:
        row = connection.execute(
            "SELECT * FROM engagements WHERE engagement_id = ?", (engagement_id,)
        ).fetchone()
    if row is None:
        return None
    return EngagementRecord(
        engagement_id=row["engagement_id"],
        project_id=row["project_id"],
        name=row["name"],
        objective=row["objective"],
        status=row["status"],
        assessment_profile=(
            "hybrid" if row["assessment_profile"] == "mixed" else row["assessment_profile"]
        ),
        operating_mode=row["operating_mode"],
        scope_mode=row["scope_mode"],
        execution_impact_profile=row["execution_impact_profile"],
        stealth_strategy=StealthStrategy.model_validate(
            _json_load(row["stealth_strategy_json"]) if row["stealth_strategy_json"] else {}
        ),
        stealth_strategy_version=row["stealth_strategy_version"],
        lifecycle_entry_point=LifecycleEntryPoint(row["lifecycle_entry_point"]),
        active_stage_id=row["active_stage_id"],
        scope=_json_load(row["scope_json"]) if row["scope_json"] else None,
        created_at=row["created_at"],
        updated_at=row["updated_at"],
    )



def update_engagement_stealth_strategy(
    engagement_id: str,
    strategy: StealthStrategy | dict[str, object],
    *,
    expected_version: int,
    actor: str,
    change_reason: str,
) -> EngagementRecord:
    """Version and append an Engagement strategy change using optimistic concurrency."""
    normalized_actor = actor.strip()
    normalized_reason = change_reason.strip()
    if not normalized_actor or len(normalized_actor) > 256:
        raise ValueError("Strategy change actor must contain 1 to 256 characters.")
    if not normalized_reason or len(normalized_reason) > 2000:
        raise ValueError("Strategy changes require a reason of 1 to 2000 characters.")
    if expected_version < 1:
        raise ValueError("Expected strategy version must be positive.")
    selected = (
        strategy if isinstance(strategy, StealthStrategy)
        else StealthStrategy.model_validate(strategy)
    )
    now = datetime.now(UTC)
    with _connect() as connection:
        row = connection.execute(
            "SELECT stealth_strategy_json, stealth_strategy_version "
            "FROM engagements WHERE engagement_id = ? FOR UPDATE",
            (engagement_id,),
        ).fetchone()
        if row is None:
            raise ValueError("Engagement not found.")
        current_version = int(row["stealth_strategy_version"])
        if current_version != expected_version:
            raise ValueError(
                f"Stale Stealth Strategy version: expected {expected_version}, "
                f"current version is {current_version}."
            )
        previous = _json_load(row["stealth_strategy_json"])
        next_version = current_version + 1
        next_json = json.dumps(selected.model_dump(mode="json"), ensure_ascii=False)
        connection.execute(
            "UPDATE engagements SET stealth_strategy_json = CAST(? AS JSONB), "
            "stealth_strategy_version = ?, updated_at = ? WHERE engagement_id = ?",
            (next_json, next_version, now.isoformat(), engagement_id),
        )
        connection.execute(
            """
            INSERT INTO engagement_stealth_strategy_events (
                engagement_id, version, actor, change_reason,
                previous_strategy_json, strategy_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                engagement_id, next_version, normalized_actor, normalized_reason,
                json.dumps(previous, ensure_ascii=False), next_json, now.isoformat(),
            ),
        )
    updated = get_engagement(engagement_id)
    if updated is None:
        raise RuntimeError("Updated Engagement could not be loaded.")
    return updated


def list_engagement_stealth_strategy_events(
    engagement_id: str,
) -> list[StealthStrategyEventRecord]:
    """Return append-only Stealth Strategy history in version order."""
    with _connect() as connection:
        rows = connection.execute(
            "SELECT * FROM engagement_stealth_strategy_events "
            "WHERE engagement_id = ? ORDER BY version ASC",
            (engagement_id,),
        ).fetchall()
    return [
        StealthStrategyEventRecord(
            event_id=row["event_id"],
            engagement_id=row["engagement_id"],
            version=row["version"],
            actor=row["actor"],
            change_reason=row["change_reason"],
            previous_strategy=(
                StealthStrategy.model_validate(_json_load(row["previous_strategy_json"]))
                if row["previous_strategy_json"] else None
            ),
            strategy=StealthStrategy.model_validate(_json_load(row["strategy_json"])),
            created_at=row["created_at"],
        )
        for row in rows
    ]



def update_engagement(
    engagement_id: str,
    name: str,
    objective: str = "",
    assessment_profile: Literal["black_box", "gray_box", "white_box", "hybrid"] = "black_box",
    operating_mode: Literal["manual", "assisted", "automated"] = "manual",
    scope_mode: Literal["scoped", "unscoped"] = "scoped",
    execution_impact_profile: Literal["passive", "low_impact", "active", "intrusive"] = "passive",
) -> EngagementRecord:
    """Update campaign metadata without rewriting scope or assessment history."""
    existing = get_engagement(engagement_id)
    if existing is None:
        raise ValueError(f"Unknown engagement: {engagement_id}")
    if existing.status != "active":
        raise ValueError("Only active engagements can be edited")
    now = datetime.now(UTC)
    updated = EngagementRecord.model_validate(
        {
            **existing.model_dump(mode="python"),
            "name": name.strip(),
            "objective": objective.strip(),
            "assessment_profile": assessment_profile,
            "operating_mode": operating_mode,
            "scope_mode": scope_mode,
            "execution_impact_profile": execution_impact_profile,
            "updated_at": now,
        }
    )
    with _connect() as connection:
        current = connection.execute(
            "SELECT status FROM engagements WHERE engagement_id = ?",
            (engagement_id,),
        ).fetchone()
        if current is None:
            raise ValueError(f"Unknown engagement: {engagement_id}")
        if current["status"] != "active":
            raise ValueError("Only active engagements can be edited")
        connection.execute(
            "UPDATE engagements SET name = ?, objective = ?, assessment_profile = ?, "
            "operating_mode = ?, scope_mode = ?, execution_impact_profile = ?, "
            "updated_at = ? WHERE engagement_id = ?",
            (
                updated.name,
                updated.objective,
                updated.assessment_profile,
                updated.operating_mode,
                updated.scope_mode,
                updated.execution_impact_profile,
                now.isoformat(),
                engagement_id,
            ),
        )
    return updated


def list_engagements(project_id: str | None = None) -> list[EngagementRecord]:
    """List engagements, optionally restricted to one project."""
    with _connect() as connection:
        if project_id is None:
            rows = connection.execute(
                "SELECT engagement_id FROM engagements ORDER BY created_at DESC"
            ).fetchall()
        else:
            rows = connection.execute(
                "SELECT engagement_id FROM engagements WHERE project_id = ? "
                "ORDER BY created_at DESC",
                (project_id,),
            ).fetchall()
    return [
        engagement
        for row in rows
        if (engagement := get_engagement(row["engagement_id"])) is not None
    ]


def set_engagement_status(
    engagement_id: str, status: Literal["active", "closed", "archived"]
) -> None:
    """Close or archive an engagement without deleting its records."""
    if status not in {"active", "closed", "archived"}:
        raise ValueError(f"Unsupported engagement status: {status}")
    with _connect() as connection:
        current = connection.execute(
            "SELECT status FROM engagements WHERE engagement_id = ?",
            (engagement_id,),
        ).fetchone()
        if current is None:
            raise ValueError(f"Unknown engagement: {engagement_id}")
        if current["status"] == "archived" and status != "archived":
            raise ValueError("Archived engagements cannot be reopened")
        connection.execute(
            "UPDATE engagements SET status = ?, updated_at = ? WHERE engagement_id = ?",
            (status, datetime.now(UTC).isoformat(), engagement_id),
        )


def set_project_status(project_id: str, status: Literal["active", "archived"]) -> None:
    """Archive a project only after all of its engagements are closed."""
    if status not in {"active", "archived"}:
        raise ValueError(f"Unsupported project status: {status}")
    with _connect() as connection:
        current = connection.execute(
            "SELECT status FROM projects WHERE project_id = ?", (project_id,)
        ).fetchone()
        if current is None:
            raise ValueError(f"Unknown project: {project_id}")
        if current["status"] == "archived" and status != "archived":
            raise ValueError("Archived projects cannot be reopened")
        if status == "archived":
            active = connection.execute(
                "SELECT 1 FROM engagements WHERE project_id = ? AND status = 'active' LIMIT 1",
                (project_id,),
            ).fetchone()
            if active is not None:
                raise ValueError(
                    "Close or archive all active engagements before archiving a project"
                )
        connection.execute(
            "UPDATE projects SET status = ?, updated_at = ? WHERE project_id = ?",
            (status, datetime.now(UTC).isoformat(), project_id),
        )



def get_engagement_timeline(
    engagement_id: str, *, limit: int = 200
) -> list[EngagementTimelineEvent]:
    """Aggregate operational, finding, evidence, and attack-path events for one engagement."""
    bounded_limit = max(1, min(limit, 500))
    events: list[EngagementTimelineEvent] = []
    with _connect() as connection:
        reports = connection.execute(
            """
            SELECT id, created_at, parser, service_count, finding_count,
                   vulnerability_count
            FROM reports WHERE engagement_id = ?
            """,
            (engagement_id,),
        ).fetchall()
        task_rows = connection.execute(
            """
            SELECT te.event_id, te.task_id, te.event_type, te.from_status,
                   te.to_status, te.actor, te.payload_json, te.created_at,
                   t.task_type, t.target, t.tool_id
            FROM task_events te
            JOIN tasks t ON t.task_id = te.task_id
            WHERE t.engagement_id = ?
            """,
            (engagement_id,),
        ).fetchall()
        poc_event_rows = connection.execute(
            """
            SELECT pe.event_id, pe.attempt_id, pe.event_type, pe.from_status,
                   pe.to_status, pe.actor, pe.payload_json, pe.created_at,
                   pa.poc_id, pa.revision_number, pa.task_id, pa.source_sha256,
                   pa.validation_id
            FROM poc_execution_events pe
            JOIN poc_execution_attempts pa ON pa.attempt_id = pe.attempt_id
            WHERE pa.engagement_id = ?
            """,
            (engagement_id,),
        ).fetchall()
        scope_rows = connection.execute(
            """
            SELECT decision_id, scope_request_json, scope_decision_json,
                   created_at, created_by
            FROM scope_decisions WHERE engagement_id = ?
            """,
            (engagement_id,),
        ).fetchall()
        asset_rows = connection.execute(
            """
            SELECT observation_id, asset_id, source, source_ref, confidence,
                   details_json, observed_at, created_at, created_by
            FROM asset_observations WHERE engagement_id = ?
            """,
            (engagement_id,),
        ).fetchall()
        finding_rows = connection.execute(
            """
            SELECT event_id, finding_id, from_status, to_status,
                   actor, note, created_at
            FROM finding_events WHERE engagement_id = ?
            """,
            (engagement_id,),
        ).fetchall()
        evidence_rows = connection.execute(
            """
            SELECT record_id, subject_kind, subject_id, evidence_kind, outcome,
                   source, source_version, task_id, source_ref, artifact_id,
                   artifact_sha256, artifact_size_bytes, observed_at,
                   recorded_at, actor, context_json, supersedes_id
            FROM evidence_records
            WHERE engagement_id = ?
            """,
            (engagement_id,),
        ).fetchall()
        path_claim_rows = connection.execute(
            """
            SELECT claim_id, source_asset_id, terminal_asset_id, relationship_ids,
                   impact_objective, created_at, created_by
            FROM attack_path_claims
            WHERE engagement_id = ?
            """,
            (engagement_id,),
        ).fetchall()

    for row in reports:
        events.append(
            EngagementTimelineEvent(
                event_id=f"report:{row['id']}",
                occurred_at=row["created_at"],
                event_type="report_saved",
                entity_type="report",
                entity_id=str(row["id"]),
                actor="aptt",
                summary=f"Report saved ({row['parser']})",
                details={
                    "parser": row["parser"],
                    "service_count": row["service_count"],
                    "finding_count": row["finding_count"],
                    "vulnerability_count": row["vulnerability_count"],
                },
            )
        )
    for row in task_rows:
        events.append(
            EngagementTimelineEvent(
                event_id=f"task-event:{row['event_id']}",
                occurred_at=row["created_at"],
                event_type="task_event",
                entity_type="task",
                entity_id=row["task_id"],
                actor=row["actor"],
                summary=(
                    f"{row['task_type']} on {row['target'][:256]}: "
                    f"{row['from_status'] or 'created'} → {row['to_status']}"
                ),
                details={
                    "event_type": row["event_type"],
                    "task_type": row["task_type"],
                    "target": row["target"],
                    "tool_id": row["tool_id"],
                    "from_status": row["from_status"],
                    "to_status": row["to_status"],
                    "payload": _json_load(row["payload_json"]),
                },
            )
        )
    for row in poc_event_rows:
        events.append(
            EngagementTimelineEvent(
                event_id=f"poc-execution:{row['event_id']}",
                occurred_at=row["created_at"],
                event_type="poc_execution",
                entity_type="poc_execution_attempt",
                entity_id=row["attempt_id"],
                actor=row["actor"],
                summary=(
                    f"PoC {row['event_type'].replace('_', ' ')}: "
                    f"{row['from_status'] or 'created'} → {row['to_status']}"
                ),
                details={
                    "event_type": row["event_type"],
                    "poc_id": row["poc_id"],
                    "revision_number": row["revision_number"],
                    "task_id": row["task_id"],
                    "source_sha256": row["source_sha256"],
                    "validation_id": row["validation_id"],
                    "from_status": row["from_status"],
                    "to_status": row["to_status"],
                    "payload": _json_load(row["payload_json"]),
                },
            )
        )
    for row in scope_rows:
        decision = _json_load(row["scope_decision_json"])
        events.append(
            EngagementTimelineEvent(
                event_id=f"scope-decision:{row['decision_id']}",
                occurred_at=row["created_at"],
                event_type="scope_decision",
                entity_type="scope_decision",
                entity_id=row["decision_id"],
                actor=row["created_by"],
                summary=(
                    "Scope decision: "
                    + ("allowed" if decision.get("allowed") else "denied")
                ),
                details={
                    "request": _json_load(row["scope_request_json"]),
                    "decision": decision,
                },
            )
        )
    for row in asset_rows:
        events.append(
            EngagementTimelineEvent(
                event_id=f"asset-observation:{row['observation_id']}",
                occurred_at=row["created_at"],
                event_type="asset_observed",
                entity_type="asset",
                entity_id=row["asset_id"],
                actor=row["created_by"],
                summary=f"Asset observed from {row['source']}",
                details={
                    "source": row["source"],
                    "source_ref": row["source_ref"],
                    "confidence": row["confidence"],
                    "observed_at": row["observed_at"].isoformat(),
                    "observation": _json_load(row["details_json"]),
                },
            )
        )
    for row in finding_rows:
        events.append(
            EngagementTimelineEvent(
                event_id=f"finding-event:{row['event_id']}",
                occurred_at=row["created_at"],
                event_type="finding_lifecycle",
                entity_type="finding",
                entity_id=row["finding_id"],
                actor=row["actor"],
                summary=(
                    f"Finding status: {row['from_status'] or 'first observed'} "
                    f"→ {row['to_status']}"
                ),
                details={
                    "from_status": row["from_status"],
                    "to_status": row["to_status"],
                    "note": row["note"],
                },
            )
        )
    for row in evidence_rows:
        events.append(
            EngagementTimelineEvent(
                event_id=f"evidence:{row['record_id']}",
                occurred_at=row["recorded_at"],
                event_type="evidence_recorded",
                entity_type=row["subject_kind"],
                entity_id=row["subject_id"],
                actor=row["actor"],
                summary=(
                    f"{row['outcome'].replace('_', ' ').title()} "
                    f"{row['evidence_kind']} evidence for {row['subject_kind']}"
                ),
                details={
                    "record_id": row["record_id"],
                    "subject_kind": row["subject_kind"],
                    "subject_id": row["subject_id"],
                    "evidence_kind": row["evidence_kind"],
                    "outcome": row["outcome"],
                    "source": row["source"],
                    "source_version": row["source_version"],
                    "task_id": row["task_id"],
                    "source_ref": row["source_ref"],
                    "artifact_id": row["artifact_id"],
                    "artifact_sha256": row["artifact_sha256"],
                    "artifact_size_bytes": row["artifact_size_bytes"],
                    "observed_at": row["observed_at"].isoformat(),
                    "supersedes_id": row["supersedes_id"],
                    "context": _json_load(row["context_json"]),
                },
            )
        )
    for row in path_claim_rows:
        relationship_ids = list(row["relationship_ids"] or [])
        events.append(
            EngagementTimelineEvent(
                event_id=f"attack-path-claim:{row['claim_id']}",
                occurred_at=row["created_at"],
                event_type="attack_path_claimed",
                entity_type="attack_path_claim",
                entity_id=row["claim_id"],
                actor=row["created_by"],
                summary=(
                    f"Attack path claim created: {len(relationship_ids)} transitions; "
                    f"{row['impact_objective'][:180]}"
                ),
                details={
                    "claim_id": row["claim_id"],
                    "source_asset_id": row["source_asset_id"],
                    "terminal_asset_id": row["terminal_asset_id"],
                    "relationship_ids": relationship_ids,
                    "relationship_count": len(relationship_ids),
                    "impact_objective": row["impact_objective"],
                    "evaluation": "not included in this event; query the current path evaluation",
                },
            )
        )
    events.sort(
        key=lambda item: (item.occurred_at, item.event_id),
        reverse=True,
    )
    return events[:bounded_limit]


def get_engagement_findings(
    engagement_id: str,
) -> list[EngagementFindingRecord]:
    """Return canonical findings and lifecycle state for one engagement."""
    with _connect() as connection:
        rows = connection.execute(
            """
            SELECT engagement_id, finding_id, finding_json, status, first_seen,
                   last_seen, occurrence_count, last_report_id
            FROM engagement_findings
            WHERE engagement_id = ?
            ORDER BY last_seen DESC, finding_id
            """,
            (engagement_id,),
        ).fetchall()
    return [
        EngagementFindingRecord(
            engagement_id=row["engagement_id"],
            finding_id=row["finding_id"],
            finding=Finding.model_validate(_json_load(row["finding_json"])),
            status=row["status"],
            first_seen=row["first_seen"],
            last_seen=row["last_seen"],
            occurrence_count=row["occurrence_count"],
            last_report_id=row["last_report_id"],
        )
        for row in rows
    ]


def update_finding_status(
    engagement_id: str,
    finding_id: str,
    status: FindingStatus,
    *,
    actor: str = "operator",
    note: str | None = None,
) -> None:
    """Change one finding lifecycle state and append an immutable audit event."""
    if status not in {"new", "confirmed", "false_positive", "accepted", "fixed"}:
        raise ValueError(f"Unsupported finding status: {status}")
    normalized_actor = actor.strip()
    normalized_note = note.strip() if note is not None else None
    if not normalized_actor or len(normalized_actor) > 256:
        raise ValueError("Finding event actor must contain 1 to 256 characters.")
    if normalized_note == "":
        normalized_note = None
    if normalized_note is not None and len(normalized_note) > 2000:
        raise ValueError("Finding event note cannot exceed 2000 characters.")
    with _connect() as connection:
        engagement = connection.execute(
            "SELECT status FROM engagements WHERE engagement_id = ?",
            (engagement_id,),
        ).fetchone()
        if engagement is None:
            raise ValueError(f"Unknown engagement: {engagement_id}")
        if engagement["status"] != "active":
            raise ValueError("Cannot update findings in a non-active engagement.")
        current = connection.execute(
            """
            SELECT status FROM engagement_findings
            WHERE engagement_id = ? AND finding_id = ?
            FOR UPDATE
            """,
            (engagement_id, finding_id),
        ).fetchone()
        if current is None:
            raise ValueError("Finding not found in the selected engagement.")
        previous_status = current["status"]
        if previous_status == status:
            return
        now = datetime.now(UTC)
        connection.execute(
            """
            UPDATE engagement_findings SET status = ?
            WHERE engagement_id = ? AND finding_id = ?
            """,
            (status, engagement_id, finding_id),
        )
        connection.execute(
            """
            INSERT INTO finding_events (
                engagement_id, finding_id, from_status, to_status,
                actor, note, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                engagement_id,
                finding_id,
                previous_status,
                status,
                normalized_actor,
                normalized_note,
                now,
            ),
        )


def list_finding_events(
    engagement_id: str, finding_id: str
) -> list[FindingEventRecord]:
    """Return append-only lifecycle history for one engagement finding."""
    with _connect() as connection:
        rows = connection.execute(
            """
            SELECT event_id, engagement_id, finding_id, from_status, to_status,
                   actor, note, created_at
            FROM finding_events
            WHERE engagement_id = ? AND finding_id = ?
            ORDER BY event_id
            """,
            (engagement_id, finding_id),
        ).fetchall()
    return [
        FindingEventRecord(
            event_id=row["event_id"],
            engagement_id=row["engagement_id"],
            finding_id=row["finding_id"],
            from_status=row["from_status"],
            to_status=row["to_status"],
            actor=row["actor"],
            note=row["note"],
            created_at=row["created_at"],
        )
        for row in rows
    ]




def get_engagement_recommendations(
    engagement_id: str,
) -> list[EngagementRecommendationRecord]:
    """Return one canonical record per stable recommendation ID in an engagement."""
    with _connect() as connection:
        rows = connection.execute(
            """
            SELECT engagement_id, recommendation_id, recommendation_json, status,
                   first_seen, last_seen, occurrence_count, last_report_id
            FROM engagement_recommendations
            WHERE engagement_id = ?
            ORDER BY last_seen DESC, recommendation_id
            """,
            (engagement_id,),
        ).fetchall()
    records: list[EngagementRecommendationRecord] = []
    for row in rows:
        recommendation_payload = _json_load(row["recommendation_json"])
        recommendation_payload["status"] = row["status"]
        records.append(
            EngagementRecommendationRecord(
                engagement_id=row["engagement_id"],
                recommendation_id=row["recommendation_id"],
                recommendation=recommendation_payload,
                first_seen=row["first_seen"],
                last_seen=row["last_seen"],
                occurrence_count=row["occurrence_count"],
                last_report_id=row["last_report_id"],
            )
        )
    return records


def _validate_task_idempotency_match(
    existing: TaskRecord,
    *,
    task_type: str,
    target: str,
    action: ScopeAction,
    tool_id: str,
    input_data: dict[str, object] | None,
    approval_required: bool,
    third_party: bool | None,
    priority: int,
) -> None:
    """Reject reuse of one idempotency key for a different task payload."""
    existing_input = dict(existing.input or {})
    requested_input = dict(input_data or {})
    # Stage attribution is server-derived display metadata, not part of the
    # caller's idempotent Task request.
    existing_input.pop("aptt_stage", None)
    requested_input.pop("aptt_stage", None)
    if (
        existing.task_type != task_type
        or existing.target != target
        or existing.action != action.value
        or existing.tool_id != tool_id
        or existing_input != requested_input
        or existing.approval_required != approval_required
        or existing.priority != priority
    ):
        raise ValueError(
            "Task idempotency key is already associated with different parameters."
        )
    if existing.scope_decision_id is None:
        raise ValueError("Existing task has no Scope decision for idempotency comparison.")
    previous_decision = get_scope_decision(
        existing.engagement_id, existing.scope_decision_id
    )
    if (
        previous_decision is None
        or previous_decision["request"].third_party != third_party
    ):
        raise ValueError(
            "Task idempotency key is already associated with different parameters."
        )


def _normalize_task_finding_links(
    input_data: dict[str, object] | None,
) -> tuple[dict[str, object], list[str]]:
    """Normalize immutable Finding links carried by a Task's input snapshot."""
    normalized = dict(input_data or {})
    if "finding_ids" not in normalized:
        return normalized, []
    raw_ids = normalized["finding_ids"]
    if (
        not isinstance(raw_ids, list)
        or not raw_ids
        or len(raw_ids) > 100
        or any(
            not isinstance(item, str)
            or re.fullmatch(r"[0-9a-f]{24}", item) is None
            for item in raw_ids
        )
    ):
        raise ValueError(
            "Task input finding_ids must contain 1 to 100 canonical Finding IDs."
        )
    if len(set(raw_ids)) != len(raw_ids):
        raise ValueError("Task input finding_ids cannot contain duplicates.")
    normalized_ids = sorted(raw_ids)
    normalized["finding_ids"] = normalized_ids
    return normalized, normalized_ids


def create_task(
    *,
    engagement_id: str,
    task_type: str,
    target: str,
    action: ScopeAction,
    tool_id: str,
    idempotency_key: str,
    created_by: str,
    input_data: dict[str, object] | None = None,
    approval_required: bool = False,
    third_party: bool | None = None,
    priority: int = 50,
    stealth_strategy_snapshot: StealthStrategy | dict[str, object] | None = None,
    stealth_strategy_version_snapshot: int | None = None,
    defer_dispatch: bool = False,
) -> TaskRecord:
    """Create one idempotent task after a persisted queue-time Scope decision.

    Deferred tasks remain non-runnable until a batch handoff has persisted its
    complete dependency graph.
    """
    actor = created_by.strip()
    key = idempotency_key.strip()
    if not actor or len(actor) > 256:
        raise ValueError("Task actor must contain 1 to 256 characters.")
    if not key or len(key) > 128:
        raise ValueError("Task idempotency key must contain 1 to 128 characters.")
    if not task_type.strip() or len(task_type) > 64:
        raise ValueError("Task type must contain 1 to 64 characters.")
    if not target.strip() or len(target) > 2048:
        raise ValueError("Task target must contain 1 to 2048 characters.")
    if not tool_id.strip() or len(tool_id) > 128:
        raise ValueError("Task tool ID must contain 1 to 128 characters.")
    if (
        not isinstance(priority, int)
        or isinstance(priority, bool)
        or not 0 <= priority <= 100
    ):
        raise ValueError("Task priority must be an integer between 0 and 100.")
    if input_data is not None and not isinstance(input_data, dict):
        raise ValueError("Task input must be a JSON object.")
    normalized_input, linked_finding_ids = _normalize_task_finding_links(input_data)
    if "aptt_stage" in normalized_input:
        raise ValueError("Task input key 'aptt_stage' is reserved for server attribution.")
    action = ScopeAction(action)
    existing_id: str | None = None
    with _connect() as connection:
        existing = connection.execute(
            "SELECT task_id FROM tasks WHERE engagement_id = ? AND idempotency_key = ?",
            (engagement_id, key),
        ).fetchone()
        if existing is not None:
            existing_id = existing["task_id"]
    if existing_id is not None:
        existing_task = get_task(existing_id)
        if existing_task is None:
            raise RuntimeError("Idempotent task disappeared during lookup.")
        _validate_task_idempotency_match(
            existing_task,
            task_type=task_type,
            target=target,
            action=action,
            tool_id=tool_id,
            input_data=normalized_input,
            approval_required=approval_required,
            third_party=third_party,
            priority=priority,
        )
        return existing_task

    engagement = get_engagement(engagement_id)
    if engagement is None or engagement.status != "active":
        raise ValueError("Task creation requires an active engagement.")
    active_stage_id = getattr(engagement, "active_stage_id", None)
    if isinstance(active_stage_id, str) and active_stage_id:
        normalized_input["aptt_stage"] = {"stage_id": active_stage_id}
    if linked_finding_ids:
        with _connect() as connection:
            for linked_finding_id in linked_finding_ids:
                linked_finding = connection.execute(
                    """
                    SELECT 1 FROM engagement_findings
                    WHERE engagement_id = ? AND finding_id = ?
                    """,
                    (engagement_id, linked_finding_id),
                ).fetchone()
                if linked_finding is None:
                    raise ValueError(
                        "Task finding_ids must reference Findings in the same engagement."
                    )
    if (stealth_strategy_snapshot is None) != (stealth_strategy_version_snapshot is None):
        raise ValueError("Strategy snapshot and version must be supplied together.")
    selected_strategy = (
        engagement.stealth_strategy
        if stealth_strategy_snapshot is None
        else StealthStrategy.model_validate(stealth_strategy_snapshot)
    )
    selected_strategy_version = (
        engagement.stealth_strategy_version
        if stealth_strategy_version_snapshot is None
        else stealth_strategy_version_snapshot
    )
    if selected_strategy_version < 1:
        raise ValueError("Stealth Strategy snapshot version must be positive.")
    task_id = str(uuid4())
    decision = record_scope_decision(
        ScopeRequest(
            engagement_id=engagement_id,
            target=target,
            action=action,
            third_party=third_party,
        ),
        created_by=actor,
        task_id=task_id,
    )
    dispatch = decide_task_dispatch(
        operating_mode=engagement.operating_mode,
        # Scope is retained for audit/provenance, never as a permission gate.
        policy_allowed=True,
        impact_allowed=True,
        approval_required=approval_required,
    )
    status_map = {
        DispatchState.BLOCKED_POLICY: TaskStatus.BLOCKED,
        DispatchState.BLOCKED_IMPACT: TaskStatus.BLOCKED,
        DispatchState.WAITING_FOR_OPERATOR: TaskStatus.AWAITING_OPERATOR,
        DispatchState.WAITING_FOR_APPROVAL: TaskStatus.AWAITING_APPROVAL,
        DispatchState.READY: TaskStatus.QUEUED,
    }
    if not isinstance(defer_dispatch, bool):
        raise ValueError("Deferred Task dispatch flag must be boolean.")
    status = TaskStatus.AWAITING_OPERATOR if defer_dispatch else status_map[dispatch.state]
    now = datetime.now(UTC)
    task = TaskRecord(
        task_id=task_id,
        engagement_id=engagement_id,
        task_type=task_type,
        target=target,
        action=action.value,
        tool_id=tool_id,
        priority=priority,
        operating_mode=engagement.operating_mode,
        execution_impact_profile=engagement.execution_impact_profile,
        stealth_strategy=selected_strategy,
        stealth_strategy_version=selected_strategy_version,
        status=status,
        scope_decision_id=decision.decision_id,
        idempotency_key=key,
        input=normalized_input,
        attempt=0,
        approval_required=approval_required,
        created_by=actor,
        created_at=now,
        updated_at=now,
    )
    with _connect() as connection:
        inserted = connection.execute(
            """
            INSERT INTO tasks (
                task_id, engagement_id, task_type, target, action, tool_id, priority,
                operating_mode, execution_impact_profile, stealth_strategy_json,
                stealth_strategy_version, status, scope_decision_id, idempotency_key,
                input_json, result_json,
                error_text, attempt,
                approval_required, created_by, created_at, updated_at,
                started_at, finished_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT (engagement_id, idempotency_key) DO NOTHING
            RETURNING task_id
            """,
            (
                task.task_id,
                task.engagement_id,
                task.task_type,
                task.target,
                task.action,
                task.tool_id,
                task.priority,
                task.operating_mode,
                task.execution_impact_profile,
                json.dumps(
                    task.stealth_strategy.model_dump(mode="json"), ensure_ascii=False
                ),
                task.stealth_strategy_version,
                task.status.value,
                task.scope_decision_id,
                task.idempotency_key,
                json.dumps(task.input, ensure_ascii=False),
                None,
                None,
                task.attempt,
                task.approval_required,
                task.created_by,
                task.created_at.isoformat(),
                task.updated_at.isoformat(),
                None,
                None,
            ),
        ).fetchone()
        if inserted is None:
            existing = connection.execute(
                "SELECT task_id FROM tasks WHERE engagement_id = ? AND idempotency_key = ?",
                (engagement_id, key),
            ).fetchone()
            existing_id = existing["task_id"]
        else:
            connection.execute(
                """
                INSERT INTO task_events (
                    task_id, event_type, from_status, to_status, actor,
                    payload_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    task.task_id,
                    "created",
                    None,
                    task.status.value,
                    actor,
                    json.dumps(
                        {
                            "scope_decision_id": decision.decision_id,
                            "scope_mode": decision.scope_mode,
                            "dispatch_reason": dispatch.reason,
                            "priority": task.priority,
                            "stealth_profile": task.stealth_strategy.profile,
                            "stealth_strategy_version": task.stealth_strategy_version,
                            "stealth_execution_mode": task.stealth_strategy.execution_mode,
                            "stage_id": active_stage_id,
                        },
                        ensure_ascii=False,
                    ),
                    now.isoformat(),
                ),
            )
            existing_id = task.task_id
    created = get_task(existing_id)
    if created is None:
        raise RuntimeError("Created task could not be loaded.")
    _validate_task_idempotency_match(
        created,
        task_type=task_type,
        target=target,
        action=action,
        tool_id=tool_id,
        input_data=normalized_input,
        approval_required=approval_required,
        third_party=third_party,
        priority=priority,
    )
    return created


def get_task(task_id: str) -> TaskRecord | None:
    """Load one persistent task snapshot."""
    with _connect() as connection:
        row = connection.execute(
            "SELECT * FROM tasks WHERE task_id = ?", (task_id,)
        ).fetchone()
    if row is None:
        return None
    return TaskRecord(
        task_id=row["task_id"],
        engagement_id=row["engagement_id"],
        task_type=row["task_type"],
        target=row["target"],
        action=row["action"],
        tool_id=row["tool_id"],
        priority=row["priority"],
        operating_mode=row["operating_mode"],
        execution_impact_profile=row["execution_impact_profile"],
        stealth_strategy=StealthStrategy.model_validate(
            _json_load(row["stealth_strategy_json"]) if row["stealth_strategy_json"] else {}
        ),
        stealth_strategy_version=row["stealth_strategy_version"],
        status=row["status"],
        scope_decision_id=row["scope_decision_id"],
        idempotency_key=row["idempotency_key"],
        input=_json_load(row["input_json"]),
        result=_json_load(row["result_json"]) if row["result_json"] else None,
        error=row["error_text"],
        attempt=row["attempt"],
        approval_required=row["approval_required"],
        created_by=row["created_by"],
        created_at=row["created_at"],
        updated_at=row["updated_at"],
        started_at=row["started_at"],
        finished_at=row["finished_at"],
        worker_id=row["worker_id"],
        lease_expires_at=row["lease_expires_at"],
        heartbeat_at=row["heartbeat_at"],
    )


def list_tasks(
    engagement_id: str, *, status: TaskStatus | None = None, limit: int = 100
) -> list[TaskRecord]:
    """List recent tasks within one engagement."""
    bounded_limit = max(1, min(limit, 500))
    with _connect() as connection:
        if status is None:
            rows = connection.execute(
                "SELECT task_id FROM tasks WHERE engagement_id = ? "
                "ORDER BY created_at DESC LIMIT ?",
                (engagement_id, bounded_limit),
            ).fetchall()
        else:
            rows = connection.execute(
                "SELECT task_id FROM tasks WHERE engagement_id = ? AND status = ? "
                "ORDER BY created_at DESC LIMIT ?",
                (engagement_id, status.value, bounded_limit),
            ).fetchall()
    return [
        task for row in rows
        if (task := get_task(row["task_id"])) is not None
    ]




def add_task_dependencies(
    task_id: str, depends_on_task_ids: Sequence[str], *, actor: str
) -> list[dict[str, object]]:
    """Attach same-engagement prerequisites before a task has been dispatched.

    Edges are immutable once execution begins. The recursive check rejects cycles
    before any edge is written, and all edges are committed atomically.
    """
    normalized_actor = actor.strip()
    if not normalized_actor or len(normalized_actor) > 256:
        raise ValueError("Dependency actor must contain 1 to 256 characters.")
    if isinstance(depends_on_task_ids, (str, bytes)):
        raise ValueError("Task prerequisites must be a sequence of task IDs.")
    raw_ids = list(depends_on_task_ids)
    if not 1 <= len(raw_ids) <= 100:
        raise ValueError("Specify between 1 and 100 prerequisite task IDs.")
    if any(not isinstance(item, str) or not item.strip() for item in raw_ids):
        raise ValueError("Every prerequisite must be a non-empty task ID.")
    normalized_ids = list(dict.fromkeys(item.strip() for item in raw_ids))
    if len(normalized_ids) != len(raw_ids):
        raise ValueError("Duplicate prerequisite task IDs are not allowed.")
    now = datetime.now(UTC)
    with _connect() as connection:
        # Serialize graph mutations so concurrent A->B and B->A requests
        # cannot both pass the recursive cycle check against stale snapshots.
        connection.execute(
            "SELECT pg_advisory_xact_lock(?)", (_TASK_DEPENDENCY_GRAPH_LOCK,)
        )
        task = connection.execute(
            "SELECT engagement_id, status FROM tasks WHERE task_id = ? FOR UPDATE",
            (task_id,),
        ).fetchone()
        if task is None:
            raise ValueError(f"Unknown task: {task_id}")
        if task["status"] not in {
            TaskStatus.AWAITING_OPERATOR.value,
            TaskStatus.AWAITING_APPROVAL.value,
            TaskStatus.QUEUED.value,
        }:
            raise ValueError("Dependencies can only be changed before task dispatch.")
        existing = connection.execute(
            "SELECT depends_on_task_id FROM task_dependencies WHERE task_id = ?",
            (task_id,),
        ).fetchall()
        existing_ids = {str(row["depends_on_task_id"]) for row in existing}
        for prerequisite_id in normalized_ids:
            if prerequisite_id == task_id:
                raise ValueError("A task cannot depend on itself.")
            prerequisite = connection.execute(
                "SELECT engagement_id FROM tasks WHERE task_id = ?",
                (prerequisite_id,),
            ).fetchone()
            if prerequisite is None:
                raise ValueError(f"Unknown prerequisite task: {prerequisite_id}")
            if prerequisite["engagement_id"] != task["engagement_id"]:
                raise ValueError("Task dependencies must belong to the same engagement.")
            if prerequisite_id in existing_ids:
                raise ValueError(f"Dependency already exists: {prerequisite_id}")
            cycle = connection.execute(
                """
                WITH RECURSIVE ancestors(task_id) AS (
                    SELECT depends_on_task_id FROM task_dependencies WHERE task_id = ?
                    UNION
                    SELECT td.depends_on_task_id
                    FROM task_dependencies td
                    JOIN ancestors a ON td.task_id = a.task_id
                )
                SELECT 1 FROM ancestors WHERE task_id = ? LIMIT 1
                """,
                (prerequisite_id, task_id),
            ).fetchone()
            if cycle is not None:
                raise ValueError("Task dependency would create a cycle.")
        for prerequisite_id in normalized_ids:
            connection.execute(
                "INSERT INTO task_dependencies ("
                "task_id, depends_on_task_id, created_by, created_at"
                ") VALUES (?, ?, ?, ?)",
                (task_id, prerequisite_id, normalized_actor, now.isoformat()),
            )
        connection.execute(
            """
            INSERT INTO task_events (
                task_id, event_type, from_status, to_status, actor, payload_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                task_id, "dependencies_added", task["status"], task["status"],
                normalized_actor,
                json.dumps({"depends_on_task_ids": normalized_ids}, ensure_ascii=False),
                now.isoformat(),
            ),
        )
    return list_task_dependencies(task_id)


def list_task_dependencies(task_id: str) -> list[dict[str, object]]:
    """Return prerequisite lineage and current readiness for one task."""
    with _connect() as connection:
        exists = connection.execute(
            "SELECT 1 FROM tasks WHERE task_id = ?", (task_id,)
        ).fetchone()
        if exists is None:
            raise ValueError(f"Unknown task: {task_id}")
        rows = connection.execute(
            """
            SELECT td.depends_on_task_id, td.created_by, td.created_at,
                   prerequisite.status, prerequisite.task_type, prerequisite.tool_id
            FROM task_dependencies td
            JOIN tasks prerequisite ON prerequisite.task_id = td.depends_on_task_id
            WHERE td.task_id = ?
            ORDER BY td.created_at, td.depends_on_task_id
            """,
            (task_id,),
        ).fetchall()
    return [
        {
            "task_id": row["depends_on_task_id"],
            "status": row["status"],
            "task_type": row["task_type"],
            "tool_id": row["tool_id"],
            "created_by": row["created_by"],
            "created_at": row["created_at"],
            "satisfied": row["status"] == TaskStatus.SUCCEEDED.value,
            "terminal_failure": row["status"] in {
                TaskStatus.FAILED.value, TaskStatus.BLOCKED.value, TaskStatus.CANCELLED.value
            },
        }
        for row in rows
    ]


def get_engagement_task_dependency_graph(
    engagement_id: str, *, limit: int = 1000
) -> dict[str, object]:
    """Return a bounded, engagement-isolated task dependency graph and readiness summary."""
    if not isinstance(engagement_id, str) or not engagement_id.strip():
        raise ValueError("Task dependency graph requires an engagement ID.")
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 5000:
        raise ValueError("Task dependency graph limit must be between 1 and 5000.")
    with _connect() as connection:
        engagement = connection.execute(
            "SELECT 1 FROM engagements WHERE engagement_id = ?", (engagement_id,)
        ).fetchone()
        if engagement is None:
            raise ValueError(f"Unknown engagement: {engagement_id}")
        task_rows = connection.execute(
            "SELECT task_id, task_type, target, tool_id, status, priority, created_at "
            "FROM tasks WHERE engagement_id = ? ORDER BY created_at, task_id LIMIT ?",
            (engagement_id, limit + 1),
        ).fetchall()
        if len(task_rows) > limit:
            raise ValueError(
                f"Task dependency graph exceeds the {limit}-task safety limit; "
                "narrow the Engagement or request a larger supported limit."
            )
        edge_rows = connection.execute(
            "SELECT td.task_id, td.depends_on_task_id, prerequisite.status AS prerequisite_status "
            "FROM task_dependencies td "
            "JOIN tasks dependent ON dependent.task_id = td.task_id "
            "JOIN tasks prerequisite ON prerequisite.task_id = td.depends_on_task_id "
            "WHERE dependent.engagement_id = ? "
            "ORDER BY td.task_id, td.created_at, td.depends_on_task_id",
            (engagement_id,),
        ).fetchall()
    incoming: dict[str, list[dict[str, object]]] = {}
    edges: list[dict[str, object]] = []
    for row in edge_rows:
        prerequisite_status = str(row["prerequisite_status"])
        edge = {
            "task_id": str(row["task_id"]),
            "depends_on_task_id": str(row["depends_on_task_id"]),
            "prerequisite_status": prerequisite_status,
            "satisfied": prerequisite_status == TaskStatus.SUCCEEDED.value,
            "terminal_failure": prerequisite_status in {
                TaskStatus.FAILED.value, TaskStatus.BLOCKED.value,
                TaskStatus.CANCELLED.value,
            },
        }
        edges.append(edge)
        incoming.setdefault(str(row["task_id"]), []).append(edge)
    nodes: list[dict[str, object]] = []
    ready_queued = waiting_queued = failed_queued = 0
    for row in task_rows:
        task_id = str(row["task_id"])
        status = str(row["status"])
        prerequisites = incoming.get(task_id, [])
        satisfied = all(bool(item["satisfied"]) for item in prerequisites)
        failed = any(bool(item["terminal_failure"]) for item in prerequisites)
        dispatchable = status == TaskStatus.QUEUED.value and satisfied
        if status == TaskStatus.QUEUED.value:
            if dispatchable:
                ready_queued += 1
            elif failed:
                failed_queued += 1
            else:
                waiting_queued += 1
        created_at = row["created_at"]
        nodes.append({
            "task_id": task_id,
            "task_type": str(row["task_type"]),
            "target": str(row["target"]),
            "tool_id": str(row["tool_id"]),
            "status": status,
            "priority": int(row["priority"]),
            "created_at": created_at.isoformat()
            if isinstance(created_at, datetime) else str(created_at),
            "prerequisite_count": len(prerequisites),
            "prerequisites_satisfied": satisfied,
            "has_failed_prerequisite": failed,
            "dispatchable": dispatchable,
        })
    return {
        "engagement_id": engagement_id,
        "nodes": nodes,
        "edges": edges,
        "summary": {
            "task_count": len(nodes),
            "dependency_count": len(edges),
            "ready_queued": ready_queued,
            "waiting_queued": waiting_queued,
            "failed_prerequisite_queued": failed_queued,
        },
        "limit": limit,
    }


def get_task_queue_overview(engagement_id: str) -> dict[str, object]:
    """Return exact PostgreSQL task queue counts and lease health for one engagement."""
    if not isinstance(engagement_id, str) or not engagement_id.strip():
        raise ValueError("Task queue overview requires an engagement ID.")
    now = datetime.now(UTC)
    with _connect() as connection:
        status_rows = connection.execute(
            "SELECT status, COUNT(*) AS task_count, MIN(created_at) AS oldest_created_at "
            "FROM tasks WHERE engagement_id = ? GROUP BY status",
            (engagement_id,),
        ).fetchall()
        tool_rows = connection.execute(
            "SELECT tool_id, status, COUNT(*) AS task_count FROM tasks "
            "WHERE engagement_id = ? GROUP BY tool_id, status ORDER BY tool_id, status",
            (engagement_id,),
        ).fetchall()
        lease_row = connection.execute(
            "SELECT "
            "COUNT(*) FILTER (WHERE status = ?) AS running_count, "
            "COUNT(*) FILTER (WHERE status IN (?, ?) AND lease_expires_at > ?) AS active_leases, "
            "COUNT(*) FILTER (WHERE status IN (?, ?) AND lease_expires_at IS NOT NULL "
            "AND lease_expires_at <= ?) AS expired_leases, "
            "MIN(lease_expires_at) FILTER (WHERE status IN (?, ?) "
            "AND lease_expires_at > ?) AS next_lease_expiry "
            "FROM tasks WHERE engagement_id = ?",
            (
                TaskStatus.RUNNING.value,
                TaskStatus.RUNNING.value,
                TaskStatus.CANCELLATION_REQUESTED.value,
                now,
                TaskStatus.RUNNING.value,
                TaskStatus.CANCELLATION_REQUESTED.value,
                now,
                TaskStatus.RUNNING.value,
                TaskStatus.CANCELLATION_REQUESTED.value,
                now,
                engagement_id,
            ),
        ).fetchone()

    counts = {status.value: 0 for status in TaskStatus}
    oldest_queued = None
    for row in status_rows:
        status = str(row["status"])
        counts[status] = int(row["task_count"])
        if status == TaskStatus.QUEUED.value:
            oldest_queued = row["oldest_created_at"]
    by_tool: dict[str, dict[str, int]] = {}
    for row in tool_rows:
        by_tool.setdefault(str(row["tool_id"]), {})[str(row["status"])] = int(
            row["task_count"]
        )
    total = sum(counts.values())
    queued_count = counts[TaskStatus.QUEUED.value]
    queued_age = None
    if isinstance(oldest_queued, datetime):
        if oldest_queued.tzinfo is None:
            oldest_queued = oldest_queued.replace(tzinfo=UTC)
        queued_age = max(0, int((now - oldest_queued).total_seconds()))
    elif isinstance(oldest_queued, str):
        try:
            parsed = datetime.fromisoformat(oldest_queued.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=UTC)
            queued_age = max(0, int((now - parsed).total_seconds()))
        except ValueError:
            queued_age = None
    next_expiry = lease_row["next_lease_expiry"] if lease_row else None
    if isinstance(next_expiry, datetime):
        next_expiry = next_expiry.isoformat()
    return {
        "engagement_id": engagement_id,
        "total_tasks": total,
        "counts": counts,
        "queue_depth": queued_count,
        "waiting_for_operator": (
            counts[TaskStatus.AWAITING_OPERATOR.value]
            + counts[TaskStatus.AWAITING_APPROVAL.value]
        ),
        "running": int(lease_row["running_count"] or 0) if lease_row else 0,
        "active_leases": int(lease_row["active_leases"] or 0) if lease_row else 0,
        "expired_leases": int(lease_row["expired_leases"] or 0) if lease_row else 0,
        "oldest_queued_at": (
            oldest_queued.isoformat()
            if isinstance(oldest_queued, datetime)
            else oldest_queued
        ),
        "oldest_queued_age_seconds": queued_age,
        "next_lease_expiry": next_expiry,
        "by_tool": [
            {"tool_id": tool_id, "counts": tool_counts}
            for tool_id, tool_counts in sorted(by_tool.items())
        ],
        "generated_at": now.isoformat(),
    }


def _record_dependency_prerequisite_change(
    connection: _ConnectionAdapter,
    *,
    prerequisite_task_id: str,
    prerequisite_status: str,
    actor: str,
    occurred_at: datetime,
) -> None:
    """Append readiness audit events to every Task depending on this prerequisite."""
    dependents = connection.execute(
        "SELECT DISTINCT dependent.task_id, dependent.status "
        "FROM task_dependencies td JOIN tasks dependent ON dependent.task_id = td.task_id "
        "WHERE td.depends_on_task_id = ? ORDER BY dependent.task_id",
        (prerequisite_task_id,),
    ).fetchall()
    for dependent in dependents:
        readiness = connection.execute(
            "SELECT COUNT(*) AS total, "
            "COUNT(*) FILTER (WHERE prerequisite.status <> ?) AS unsatisfied, "
            "COUNT(*) FILTER (WHERE prerequisite.status IN (?, ?, ?)) AS terminal_failures "
            "FROM task_dependencies td "
            "JOIN tasks prerequisite ON prerequisite.task_id = td.depends_on_task_id "
            "WHERE td.task_id = ?",
            (
                TaskStatus.SUCCEEDED.value,
                TaskStatus.FAILED.value,
                TaskStatus.BLOCKED.value,
                TaskStatus.CANCELLED.value,
                dependent["task_id"],
            ),
        ).fetchone()
        unsatisfied = int(readiness["unsatisfied"] or 0)
        total = int(readiness["total"] or 0)
        terminal_failures = int(readiness["terminal_failures"] or 0)
        dependency_readiness = (
            "ready" if unsatisfied == 0
            else "blocked" if terminal_failures > 0
            else "waiting"
        )
        connection.execute(
            "INSERT INTO task_events ("
            "task_id, event_type, from_status, to_status, actor, payload_json, created_at"
            ") VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                dependent["task_id"],
                "dependency_prerequisite_changed",
                dependent["status"],
                dependent["status"],
                actor,
                json.dumps(
                    {
                        "prerequisite_task_id": prerequisite_task_id,
                        "prerequisite_status": prerequisite_status,
                        "dependency_count": total,
                        "unsatisfied_prerequisite_count": unsatisfied,
                        "terminal_failure_count": terminal_failures,
                        "readiness": dependency_readiness,
                    },
                    ensure_ascii=False,
                ),
                occurred_at.isoformat(),
            ),
        )


def transition_task_record(
    task_id: str,
    action: TaskAction,
    *,
    actor: str,
    result: dict[str, object] | None = None,
    error: str | None = None,
    worker_id: str | None = None,
    expected_attempt: int | None = None,
    lease_seconds: int = 60,
    retry_acknowledged: bool = False,
    retry_reason: str | None = None,
    poc_attempt_id: str | None = None,
) -> TaskRecord:
    """Apply one locked task transition and append an immutable event."""
    normalized_actor = actor.strip()
    if not normalized_actor or len(normalized_actor) > 256:
        raise ValueError("Task actor must contain 1 to 256 characters.")
    normalized_retry_reason = str(retry_reason or "").strip()
    if action is TaskAction.RETRY:
        if retry_acknowledged is not True:
            raise ValueError(
                "Retry requires explicit acknowledgement that the previous attempt "
                "may already have produced external side effects."
            )
        if not normalized_retry_reason or len(normalized_retry_reason) > 2000:
            raise ValueError("Retry requires an operator reason of 1 to 2000 characters.")
    now = datetime.now(UTC)
    fresh_scope_decision_id: str | None = None
    if action is TaskAction.DISPATCH:
        snapshot = get_task(task_id)
        if snapshot is None:
            raise ValueError(f"Unknown task: {task_id}")
        if snapshot.status is not TaskStatus.QUEUED:
            raise ValueError("Only queued tasks can be dispatched.")
        engagement = get_engagement(snapshot.engagement_id)
        if engagement is None or engagement.status != "active":
            raise ValueError("Task dispatch requires an active engagement.")
        worker_queued_poc = (
            snapshot.tool_id == "poc_operator"
            and snapshot.task_type == "poc_execution"
            and snapshot.input.get("execution_mode") == "worker_queued"
        )
        if not worker_queued_poc:
            if (
                snapshot.operating_mode != engagement.operating_mode
                or snapshot.execution_impact_profile != engagement.execution_impact_profile
            ):
                raise ValueError(
                    "Engagement operating or impact profile changed after task creation."
                )
            if snapshot.scope_decision_id is None:
                raise ValueError("Task has no persisted Scope preflight decision.")
            prior = get_scope_decision(snapshot.engagement_id, snapshot.scope_decision_id)
            if prior is None:
                raise ValueError("Task Scope preflight decision is missing.")
            prior_decision = prior["decision"]
            prior_request = prior["request"]
            if (
                not prior_decision.allowed
                or prior_decision.scope_mode != engagement.scope_mode
                or prior.get("task_id") != task_id
                or prior_request.target != snapshot.target
                or prior_request.action.value != snapshot.action
            ):
                raise ValueError("Task Scope preflight lineage or mode no longer matches.")
            fresh_decision = record_scope_decision(
                prior_request.model_copy(update={"requested_at": now}),
                created_by=normalized_actor,
                task_id=task_id,
            )
            if not fresh_decision.allowed:
                raise ValueError(
                    "Task dispatch was denied by current Scope/impact policy: "
                    + fresh_decision.reason
                )
            fresh_scope_decision_id = fresh_decision.decision_id

    with _connect() as connection:
        row = connection.execute(
            "SELECT * FROM tasks WHERE task_id = ? FOR UPDATE", (task_id,)
        ).fetchone()
        if row is None:
            raise ValueError(f"Unknown task: {task_id}")
        if action is TaskAction.DISPATCH:
            unsatisfied = connection.execute(
                "SELECT 1 FROM task_dependencies td "
                "JOIN tasks prerequisite ON prerequisite.task_id = td.depends_on_task_id "
                "WHERE td.task_id = ? AND prerequisite.status <> ? LIMIT 1",
                (task_id, TaskStatus.SUCCEEDED.value),
            ).fetchone()
            if unsatisfied is not None:
                raise ValueError("Task has unsatisfied prerequisites and cannot be dispatched.")
        if action is TaskAction.RETRY:
            engagement_row = connection.execute(
                "SELECT status FROM engagements WHERE engagement_id = ? FOR SHARE",
                (row["engagement_id"],),
            ).fetchone()
            if engagement_row is None or engagement_row["status"] != "active":
                raise ValueError("Task retry requires an active engagement.")
        # Cancellation and worker finalization race on this row. Resolve the
        # winner while holding the row lock: once cancellation is requested,
        # no late COMPLETE/FAIL/BLOCK may overwrite the operator's decision.
        effective_action = action
        if (
            row["status"] == TaskStatus.CANCELLATION_REQUESTED.value
            and action in {TaskAction.COMPLETE, TaskAction.FAIL, TaskAction.BLOCK}
        ):
            effective_action = TaskAction.CONFIRM_CANCEL
        operator_actions = {
            TaskAction.OPERATOR_COMPLETE, TaskAction.OPERATOR_FAIL, TaskAction.OPERATOR_CANCEL
        }
        worker_queued_poc = False
        if row["tool_id"] == "poc_operator":
            task_input = _json_load(row["input_json"])
            worker_queued_poc = (
                row["task_type"] == "poc_execution"
                and isinstance(task_input, dict)
                and task_input.get("execution_mode") == "worker_queued"
            )
            if worker_queued_poc:
                allowed_worker_actions = {
                    TaskAction.OPERATOR_START, TaskAction.DISPATCH, TaskAction.COMPLETE,
                    TaskAction.FAIL, TaskAction.BLOCK, TaskAction.CANCEL,
                    TaskAction.CONFIRM_CANCEL,
                }
                if action not in allowed_worker_actions:
                    raise ValueError("Worker-queued PoC Task requires its Worker lifecycle.")
                if action is not TaskAction.OPERATOR_START:
                    attempt = connection.execute(
                        "SELECT attempt_id, status FROM poc_execution_attempts "
                        "WHERE task_id = ? AND engagement_id = ?",
                        (task_id, row["engagement_id"]),
                    ).fetchone()
                    attempt_status = attempt["status"] if attempt is not None else None
                    if action is TaskAction.BLOCK and attempt_status == "running":
                        blocked_summary = (
                            error or "Worker dispatch was blocked before PoC execution."
                        )[:4000]
                        connection.execute(
                            "UPDATE poc_execution_attempts SET status = ?, result_json = ?, "
                            "updated_at = ?, finished_at = ? WHERE attempt_id = ?",
                            (
                                "failed",
                                json.dumps({"summary": blocked_summary}, ensure_ascii=False),
                                now.isoformat(), now.isoformat(), attempt["attempt_id"],
                            ),
                        )
                        connection.execute(
                            "INSERT INTO poc_execution_events ("
                            "attempt_id, event_type, from_status, to_status, actor, "
                            "payload_json, created_at"
                            ") VALUES (?, ?, ?, ?, ?, ?, ?)",
                            (
                                attempt["attempt_id"], "execution_result_recorded",
                                "running", "failed", normalized_actor,
                                json.dumps({
                                    "summary": blocked_summary,
                                    "task_id": task_id,
                                    "worker_dispatch_blocked": True,
                                }, ensure_ascii=False),
                                now.isoformat(),
                            ),
                        )
                        attempt_status = "failed"
                    expected_statuses = {
                        TaskAction.DISPATCH: {"running"},
                        TaskAction.COMPLETE: {"succeeded", "inconclusive"},
                        TaskAction.FAIL: {"failed"},
                        TaskAction.BLOCK: {"failed"},
                        TaskAction.CANCEL: {"running"},
                        TaskAction.CONFIRM_CANCEL: {
                            "cancelled", "succeeded", "inconclusive", "failed"
                        },
                    }[effective_action]
                    if attempt is None or attempt_status not in expected_statuses:
                        raise ValueError(
                            "Worker Task transition does not match the PoC attempt state."
                        )
            else:
                if row["task_type"] != "poc_execution" or action not in operator_actions:
                    raise ValueError(
                        "PoC operator Task lifecycle must be finalized through the PoC Workbench."
                    )
                if row["status"] != TaskStatus.AWAITING_OPERATOR.value or not poc_attempt_id:
                    raise ValueError(
                        "Operator finalization requires a linked PoC attempt and an awaiting "
                        "operator Task."
                    )
                attempt = connection.execute(
                    "SELECT task_id, status FROM poc_execution_attempts "
                    "WHERE attempt_id = ? AND engagement_id = ?",
                    (poc_attempt_id, row["engagement_id"]),
                ).fetchone()
                expected_attempt_statuses = {
                    TaskAction.OPERATOR_COMPLETE: {"succeeded", "inconclusive"},
                    TaskAction.OPERATOR_FAIL: {"failed"},
                    TaskAction.OPERATOR_CANCEL: {"cancelled"},
                }[action]
                if (
                    attempt is None
                    or attempt["task_id"] != task_id
                    or attempt["status"] not in expected_attempt_statuses
                ):
                    raise ValueError(
                        "Operator Task transition must match its finalized PoC execution attempt."
                    )
        elif action in operator_actions or poc_attempt_id is not None:
            raise ValueError("Operator Task transitions require a linked PoC operator Task.")
        transition = transition_task(
            row["status"],
            effective_action,
            attempt=row["attempt"],
            approval_required=row["approval_required"],
        )
        if (
            worker_queued_poc
            and effective_action is TaskAction.CANCEL
            and transition.current is TaskStatus.CANCELLED
        ):
            cancelled_summary = "Operator cancelled the queued PoC before Worker execution."
            connection.execute(
                "UPDATE poc_execution_attempts SET status = ?, result_json = ?, "
                "updated_at = ?, finished_at = ? WHERE task_id = ? AND status = 'running'",
                (
                    "cancelled",
                    json.dumps({"summary": cancelled_summary}, ensure_ascii=False),
                    now.isoformat(),
                    now.isoformat(),
                    task_id,
                ),
            )
            connection.execute(
                "INSERT INTO poc_execution_events ("
                "attempt_id, event_type, from_status, to_status, actor, "
                "payload_json, created_at"
                ") SELECT attempt_id, ?, ?, ?, ?, ?, ? "
                "FROM poc_execution_attempts WHERE task_id = ?",
                (
                    "execution_result_recorded", "running", "cancelled", normalized_actor,
                    json.dumps({
                        "summary": cancelled_summary,
                        "task_id": task_id,
                        "worker_cancelled_before_start": True,
                    }, ensure_ascii=False),
                    now.isoformat(),
                    task_id,
                ),
            )
        started_at = row["started_at"]
        finished_at = row["finished_at"]
        current_worker_id = row["worker_id"]
        lease_expires_at = row["lease_expires_at"]
        heartbeat_at = row["heartbeat_at"]
        if transition.current is TaskStatus.RUNNING and started_at is None:
            started_at = now
        if effective_action in {
            TaskAction.COMPLETE, TaskAction.FAIL, TaskAction.BLOCK, TaskAction.CONFIRM_CANCEL
        }:
            if row["worker_id"] is not None or worker_id is not None:
                if worker_id != row["worker_id"]:
                    raise ValueError("Worker does not own this task lease.")
                if expected_attempt is None:
                    raise ValueError("Worker finalization requires the claimed task attempt.")
                if row["attempt"] != expected_attempt:
                    raise ValueError(
                        "Worker task attempt has changed; stale finalization was rejected."
                    )
                if lease_expires_at is None or lease_expires_at <= now:
                    raise ValueError("Worker task lease has expired.")
        if action is TaskAction.DISPATCH and worker_id is not None:
            if not 5 <= lease_seconds <= 3600:
                raise ValueError("Worker lease must be between 5 and 3600 seconds.")
            if current_worker_id is not None and lease_expires_at is not None:
                if lease_expires_at > now:
                    raise ValueError("Task is already leased by a worker.")
            current_worker_id = worker_id.strip()
            if not current_worker_id or len(current_worker_id) > 128:
                raise ValueError("Worker ID must contain 1 to 128 characters.")
            heartbeat_at = now
            lease_expires_at = now + timedelta(seconds=lease_seconds)
        persisted_result = result if effective_action is action else None
        persisted_error = error if effective_action is action else None
        if effective_action is TaskAction.RETRY:
            started_at = None
            finished_at = None
            current_worker_id = None
            lease_expires_at = None
            heartbeat_at = None
        elif transition.current in {
            TaskStatus.SUCCEEDED, TaskStatus.FAILED, TaskStatus.CANCELLED, TaskStatus.BLOCKED
        }:
            finished_at = now
            current_worker_id = None
            lease_expires_at = None
            heartbeat_at = None
        connection.execute(
            """
            UPDATE tasks SET status = ?, attempt = ?, result_json = ?, error_text = ?,
                updated_at = ?, started_at = ?, finished_at = ?, scope_decision_id = ?,
                worker_id = ?, lease_expires_at = ?, heartbeat_at = ?
            WHERE task_id = ?
            """,
            (
                transition.current.value,
                transition.attempt,
                (
                    json.dumps(persisted_result, ensure_ascii=False)
                    if persisted_result is not None else None
                ),
                persisted_error,
                now.isoformat(),
                started_at.isoformat() if started_at else None,
                finished_at.isoformat() if finished_at else None,
                fresh_scope_decision_id or row["scope_decision_id"],
                current_worker_id,
                lease_expires_at.isoformat() if lease_expires_at else None,
                heartbeat_at.isoformat() if heartbeat_at else None,
                task_id,
            ),
        )
        connection.execute(
            """
            INSERT INTO task_events (
                task_id, event_type, from_status, to_status, actor,
                payload_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                task_id,
                effective_action.value,
                row["status"],
                transition.current.value,
                normalized_actor,
                json.dumps(
                    {
                        "reason": transition.reason,
                        "attempt": transition.attempt,
                        "scope_decision_id": fresh_scope_decision_id or row["scope_decision_id"],
                        "error": persisted_error,
                        "requested_action": (
                            action.value if effective_action is not action else None
                        ),
                        "retry_reason": (
                            normalized_retry_reason
                            if effective_action is TaskAction.RETRY else None
                        ),
                        "acknowledge_uncertain": (
                            True if effective_action is TaskAction.RETRY else None
                        ),
                        "previous_attempt": (
                            row["attempt"] if effective_action is TaskAction.RETRY else None
                        ),
                    },
                    ensure_ascii=False,
                ),
                now.isoformat(),
            ),
        )
        if transition.current.value != row["status"]:
            _record_dependency_prerequisite_change(
                connection,
                prerequisite_task_id=task_id,
                prerequisite_status=transition.current.value,
                actor=normalized_actor,
                occurred_at=now,
            )
    updated = get_task(task_id)
    if updated is None:
        raise RuntimeError("Updated task could not be loaded.")
    return updated


def claim_next_task(
    *,
    worker_id: str,
    actor: str,
    engagement_id: str | None = None,
    tool_id: str | None = None,
    tool_ids: Sequence[str] | None = None,
    lease_seconds: int = 60,
) -> TaskRecord | None:
    """Claim the oldest eligible task, skipping candidates blocked at dispatch."""
    normalized_worker = worker_id.strip()
    if not normalized_worker or len(normalized_worker) > 128:
        raise ValueError("Worker ID must contain 1 to 128 characters.")
    if not 5 <= lease_seconds <= 3600:
        raise ValueError("Worker lease must be between 5 and 3600 seconds.")
    if tool_id is not None and tool_ids is not None:
        raise ValueError("Specify either tool_id or tool_ids, not both.")
    if tool_id is not None and (not tool_id.strip() or len(tool_id) > 128):
        raise ValueError("Worker tool filter must contain 1 to 128 characters.")
    normalized_tool_ids: tuple[str, ...] | None = None
    if tool_ids is not None:
        if isinstance(tool_ids, (str, bytes)):
            raise ValueError("Worker tool IDs must be a sequence of tool identifiers.")
        if any(not isinstance(item, str) for item in tool_ids):
            raise ValueError("Worker tool IDs must be strings.")
        normalized_tool_ids = tuple(dict.fromkeys(item.strip() for item in tool_ids))
        if (
            not normalized_tool_ids
            or len(normalized_tool_ids) > 64
            or any(not item or len(item) > 128 for item in normalized_tool_ids)
        ):
            raise ValueError("Worker tool IDs must contain 1 to 64 valid identifiers.")
    filters = ["status = ?"]
    parameters: list[object] = [TaskStatus.QUEUED.value]
    if engagement_id is not None:
        filters.append("engagement_id = ?")
        parameters.append(engagement_id)
    if tool_id is not None:
        filters.append("tool_id = ?")
        parameters.append(tool_id.strip())
    elif normalized_tool_ids is not None:
        placeholders = ", ".join("?" for _ in normalized_tool_ids)
        filters.append(f"tool_id IN ({placeholders})")
        parameters.extend(normalized_tool_ids)
    query = (
        "SELECT task_id FROM tasks WHERE "
        + " AND ".join(filters)
        + " AND NOT EXISTS ("
        "SELECT 1 FROM task_dependencies td "
        "JOIN tasks prerequisite ON prerequisite.task_id = td.depends_on_task_id "
        "WHERE td.task_id = tasks.task_id AND prerequisite.status <> ?"
        ") ORDER BY priority DESC, created_at, task_id LIMIT 1"
    )
    parameters.append(TaskStatus.SUCCEEDED.value)
    # Dependency mutations lock the Task row. Dispatch rechecks prerequisites
    # under that same row lock before changing the status to running.
    for _ in range(100):
        with _connect() as connection:
            row = connection.execute(query, tuple(parameters)).fetchone()
        if row is None:
            return None
        try:
            return transition_task_record(
                row["task_id"], TaskAction.DISPATCH, actor=actor,
                worker_id=normalized_worker, lease_seconds=lease_seconds,
            )
        except ValueError as exc:
            if (
                "Only queued tasks" in str(exc)
                or "already leased" in str(exc)
                or "unsatisfied prerequisites" in str(exc)
            ):
                continue
            try:
                transition_task_record(
                    row["task_id"],
                    TaskAction.BLOCK,
                    actor=actor,
                    error=f"Dispatch revalidation failed: {exc}"[:4000],
                )
            except ValueError:
                return None
    return None


def heartbeat_task_lease(
    task_id: str, *, worker_id: str, expected_attempt: int, lease_seconds: int = 60
) -> TaskRecord:
    """Extend a lease only while the caller owns the running task."""
    now = datetime.now(UTC)
    if not 5 <= lease_seconds <= 3600:
        raise ValueError("Worker lease must be between 5 and 3600 seconds.")
    with _connect() as connection:
        row = connection.execute(
            "SELECT status, worker_id, attempt, lease_expires_at "
            "FROM tasks WHERE task_id = ? FOR UPDATE",
            (task_id,),
        ).fetchone()
        if row is None:
            raise ValueError(f"Unknown task: {task_id}")
        if row["status"] not in {
            TaskStatus.RUNNING.value, TaskStatus.CANCELLATION_REQUESTED.value
        } or row["worker_id"] != worker_id:
            raise ValueError("Worker does not own this active task lease.")
        if row["attempt"] != expected_attempt:
            raise ValueError(
                "Worker task attempt has changed; stale heartbeat was rejected."
            )
        if row["lease_expires_at"] is None or row["lease_expires_at"] <= now:
            raise ValueError("Worker task lease has expired.")
        connection.execute(
            "UPDATE tasks SET heartbeat_at = ?, lease_expires_at = ?, updated_at = ? "
            "WHERE task_id = ?",
            (
                now.isoformat(),
                (now + timedelta(seconds=lease_seconds)).isoformat(),
                now.isoformat(),
                task_id,
            ),
        )
    task = get_task(task_id)
    if task is None:
        raise RuntimeError("Heartbeated task could not be loaded.")
    return task


def recover_expired_task_leases(*, actor: str, limit: int = 100) -> list[str]:
    """Fail stale tasks without replaying uncertain external side effects."""
    normalized_actor = actor.strip()
    if not normalized_actor or len(normalized_actor) > 256:
        raise ValueError("Recovery actor must contain 1 to 256 characters.")
    now = datetime.now(UTC)
    bounded_limit = max(1, min(limit, 500))
    recovered: list[str] = []
    with _connect() as connection:
        rows = connection.execute(
            "SELECT task_id, status, attempt, worker_id, tool_id, input_json "
            "FROM tasks WHERE status IN (?, ?) "
            "AND lease_expires_at IS NOT NULL AND lease_expires_at <= ? "
            "ORDER BY lease_expires_at LIMIT ? FOR UPDATE SKIP LOCKED",
            (
                TaskStatus.RUNNING.value,
                TaskStatus.CANCELLATION_REQUESTED.value,
                now.isoformat(),
                bounded_limit,
            ),
        ).fetchall()
        for row in rows:
            task_id = row["task_id"]
            task_input = _json_load(row["input_json"])
            if (
                row["tool_id"] == "poc_operator"
                and isinstance(task_input, dict)
                and task_input.get("execution_mode") == "worker_queued"
            ):
                poc_attempt = connection.execute(
                    "SELECT attempt_id, status FROM poc_execution_attempts WHERE task_id = ?",
                    (task_id,),
                ).fetchone()
                if poc_attempt is not None and poc_attempt["status"] == "running":
                    uncertain_summary = (
                        "Worker lease expired before the PoC result was committed; "
                        "the execution outcome is uncertain."
                    )
                    connection.execute(
                        "UPDATE poc_execution_attempts SET status = ?, result_json = ?, "
                        "updated_at = ?, finished_at = ? WHERE attempt_id = ?",
                        (
                            "inconclusive",
                            json.dumps({"summary": uncertain_summary}, ensure_ascii=False),
                            now.isoformat(), now.isoformat(), poc_attempt["attempt_id"],
                        ),
                    )
                    connection.execute(
                        "INSERT INTO poc_execution_events ("
                        "attempt_id, event_type, from_status, to_status, actor, "
                        "payload_json, created_at"
                        ") VALUES (?, ?, ?, ?, ?, ?, ?)",
                        (
                            poc_attempt["attempt_id"], "execution_result_recorded",
                            "running", "inconclusive", normalized_actor,
                            json.dumps({
                                "summary": uncertain_summary,
                                "task_id": task_id,
                                "worker_lease_expired": True,
                            }, ensure_ascii=False),
                            now.isoformat(),
                        ),
                    )
            connection.execute(
                "UPDATE tasks SET status = ?, error_text = ?, finished_at = ?, "
                "updated_at = ?, worker_id = NULL, lease_expires_at = NULL, "
                "heartbeat_at = NULL WHERE task_id = ?",
                (
                    TaskStatus.FAILED.value,
                    "Worker lease expired; execution outcome is uncertain. Manual review required.",
                    now.isoformat(),
                    now.isoformat(),
                    task_id,
                ),
            )
            artifact_rows = connection.execute(
                "SELECT artifact_id, name, media_type, sha256, size_bytes, attempt, created_at "
                "FROM task_artifacts WHERE task_id = ? ORDER BY created_at, artifact_id",
                (task_id,),
            ).fetchall()
            artifact_snapshot = [
                {
                    "artifact_id": item["artifact_id"],
                    "name": item["name"],
                    "media_type": item["media_type"],
                    "sha256": item["sha256"],
                    "size_bytes": item["size_bytes"],
                    "attempt": item["attempt"],
                    "created_at": (
                        item["created_at"].isoformat()
                        if isinstance(item["created_at"], datetime)
                        else str(item["created_at"])
                    ),
                }
                for item in artifact_rows
            ]
            connection.execute(
                "INSERT INTO task_events (task_id, event_type, from_status, to_status, "
                "actor, payload_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    task_id, "lease_expired", row["status"], TaskStatus.FAILED.value,
                    normalized_actor,
                    json.dumps(
                        {
                            "automatic_retry": False,
                            "attempt": row["attempt"],
                            "worker_id": row["worker_id"],
                            "outcome": "uncertain",
                            "artifact_count": len(artifact_snapshot),
                            "artifacts": artifact_snapshot,
                        },
                        ensure_ascii=False,
                    ),
                    now.isoformat(),
                ),
            )
            _record_dependency_prerequisite_change(
                connection,
                prerequisite_task_id=task_id,
                prerequisite_status=TaskStatus.FAILED.value,
                actor=normalized_actor,
                occurred_at=now,
            )
            recovered.append(task_id)
    return recovered


def save_task_artifact(
    task_id: str, *, name: str, media_type: str, content: bytes, actor: str,
    expected_attempt: int | None = None, require_active_lease: bool = False,
    allow_expired_lease: bool = False,
) -> dict[str, object]:
    """Persist immutable task output bytes with engagement and hash provenance."""
    normalized_name = name.strip()
    normalized_type = media_type.strip().lower()
    normalized_actor = actor.strip()
    if (
        not normalized_name
        or len(normalized_name) > 255
        or any(char in normalized_name for char in "/\\\\\r\n\x00")
    ):
        raise ValueError("Artifact name must be a safe filename of 1 to 255 characters.")
    if not normalized_type or len(normalized_type) > 128:
        raise ValueError("Artifact media type must contain 1 to 128 characters.")
    if not normalized_actor or len(normalized_actor) > 256:
        raise ValueError("Artifact actor must contain 1 to 256 characters.")
    if not isinstance(content, bytes) or len(content) > 64_000_000:
        raise ValueError("Artifact content must be bytes no larger than 64 MB.")
    digest = hashlib.sha256(content).hexdigest()
    artifact_id = str(uuid4())
    now = datetime.now(UTC)
    with _connect() as connection:
        task = connection.execute(
            "SELECT engagement_id, status, attempt, worker_id, lease_expires_at "
            "FROM tasks WHERE task_id = ? FOR UPDATE",
            (task_id,),
        ).fetchone()
        if task is None:
            raise ValueError(f"Unknown task: {task_id}")
        if expected_attempt is not None and (
            isinstance(expected_attempt, bool)
            or not isinstance(expected_attempt, int)
            or expected_attempt < 1
        ):
            raise ValueError("Expected worker attempt must be a positive integer.")
        if require_active_lease:
            if task["status"] not in {
                TaskStatus.RUNNING.value,
                TaskStatus.CANCELLATION_REQUESTED.value,
            }:
                raise ValueError(
                    "Task artifacts can only be saved while the task is actively leased."
                )
            if expected_attempt is None:
                raise ValueError("Worker artifact write requires the claimed task attempt.")
            if task["attempt"] != expected_attempt:
                raise ValueError(
                    "Worker task attempt has changed; stale artifact write was rejected."
                )
            lease_expires_at = task["lease_expires_at"]
            if lease_expires_at is None or lease_expires_at <= now:
                raise ValueError("Worker task lease has expired; artifact write rejected.")
            if task["worker_id"] != normalized_actor:
                raise ValueError("Artifact writer does not own the active task lease.")
        elif allow_expired_lease:
            if expected_attempt is None:
                raise ValueError("Late worker artifact write requires the claimed task attempt.")
            if (
                task["status"] != TaskStatus.FAILED.value
                or task["attempt"] != expected_attempt
            ):
                raise ValueError("Late artifact does not match the failed task attempt.")
            recovery_event = connection.execute(
                "SELECT payload_json FROM task_events "
                "WHERE task_id = ? AND event_type = ? "
                "ORDER BY event_id DESC LIMIT 1",
                (task_id, "lease_expired"),
            ).fetchone()
            recovery_payload = (
                _json_load(recovery_event["payload_json"])
                if recovery_event is not None else {}
            )
            if (
                recovery_payload.get("attempt") != expected_attempt
                or recovery_payload.get("worker_id") != normalized_actor
            ):
                raise ValueError(
                    "Late artifact writer does not match the expired task lease."
                )
        connection.execute(
            "INSERT INTO task_artifacts (artifact_id, task_id, engagement_id, name, "
            "media_type, content, sha256, size_bytes, attempt, created_at, created_by) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                artifact_id, task_id, task["engagement_id"], normalized_name,
                normalized_type, content, digest, len(content), task["attempt"],
                now.isoformat(), normalized_actor,
            ),
        )
        if allow_expired_lease:
            connection.execute(
                "INSERT INTO task_events (task_id, event_type, from_status, to_status, "
                "actor, payload_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    task_id,
                    "late_partial_artifact_saved",
                    TaskStatus.FAILED.value,
                    TaskStatus.FAILED.value,
                    normalized_actor,
                    json.dumps(
                        {
                            "artifact_id": artifact_id,
                            "name": normalized_name,
                            "attempt": expected_attempt,
                            "sha256": digest,
                            "size_bytes": len(content),
                        },
                        ensure_ascii=False,
                    ),
                    now.isoformat(),
                ),
            )
    return {
        "artifact_id": artifact_id, "task_id": task_id,
        "engagement_id": task["engagement_id"], "name": normalized_name,
        "attempt": task["attempt"], "media_type": normalized_type, "sha256": digest,
        "size_bytes": len(content), "created_at": now, "created_by": normalized_actor,
    }


def get_task_artifact(task_id: str, artifact_id: str) -> dict[str, object] | None:
    """Load one immutable artifact, including its raw bytes, for authorized retrieval."""
    with _connect() as connection:
        row = connection.execute(
            "SELECT a.artifact_id, a.task_id, a.engagement_id, a.name, a.media_type, a.content, "
            "a.sha256, a.size_bytes, a.attempt, a.created_at, a.created_by, "
            "t.attempt AS task_attempt, t.status AS task_status "
            "FROM task_artifacts a JOIN tasks t ON t.task_id = a.task_id "
            "WHERE a.task_id = ? AND a.artifact_id = ?",
            (task_id, artifact_id),
        ).fetchone()
    return dict(row) if row is not None else None


def list_task_artifacts(task_id: str) -> list[dict[str, object]]:
    """List metadata without loading potentially large binary content."""
    with _connect() as connection:
        rows = connection.execute(
            "SELECT artifact_id, task_id, engagement_id, name, media_type, sha256, "
            "size_bytes, attempt, created_at, created_by FROM task_artifacts "
            "WHERE task_id = ? ORDER BY created_at, artifact_id",
            (task_id,),
        ).fetchall()
    return [dict(row) for row in rows]



def record_core_operation_refresh_event(
    task_id: str,
    *,
    expected_attempt: int,
    actor: str,
    event_type: str,
    payload: dict[str, object],
) -> dict[str, object]:
    """Append one idempotent planner-refresh event to a succeeded Task."""
    normalized_actor = actor.strip()
    if not normalized_actor or len(normalized_actor) > 256:
        raise ValueError("Core refresh actor must contain 1 to 256 characters.")
    if event_type not in {
        "core_operation_candidates_refreshed",
        "core_operation_candidates_refresh_failed",
    }:
        raise ValueError("Unsupported Core operation refresh event type.")
    refresh_key = payload.get("refresh_key")
    if not isinstance(refresh_key, str) or not refresh_key.strip():
        raise ValueError("Core operation refresh events require a stable refresh_key.")
    if (
        isinstance(expected_attempt, bool)
        or not isinstance(expected_attempt, int)
        or expected_attempt < 1
    ):
        raise ValueError("Core refresh attempt must be a positive integer.")
    payload_json = json.dumps(
        payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    )
    if len(payload_json.encode("utf-8")) > 2_000_000:
        raise ValueError("Core operation refresh snapshot exceeds the 2 MB limit.")
    now = datetime.now(UTC)
    with _connect() as connection:
        task = connection.execute(
            "SELECT engagement_id, status, attempt FROM tasks "
            "WHERE task_id = ? FOR UPDATE",
            (task_id,),
        ).fetchone()
        if task is None:
            raise ValueError(f"Unknown task: {task_id}")
        expected_refresh_prefix = f"{task_id}:{expected_attempt}"
        if (
            refresh_key != expected_refresh_prefix
            and not refresh_key.startswith(f"{expected_refresh_prefix}:")
        ):
            raise ValueError("Core refresh key must bind the exact Task attempt.")
        revision_suffix = refresh_key[len(expected_refresh_prefix):]
        if len(revision_suffix) > 160 or any(
            not (character.isalnum() or character in "-_:.")
            for character in revision_suffix
        ):
            raise ValueError("Core refresh revision key contains unsupported characters.")
        if (
            payload.get("engagement_id", task["engagement_id"])
            != task["engagement_id"]
            or payload.get("source_task_id", task_id) != task_id
            or payload.get("source_attempt", expected_attempt) != expected_attempt
        ):
            raise ValueError("Core refresh payload does not match its Task lineage.")
        expected_payload_status = (
            "completed"
            if event_type == "core_operation_candidates_refreshed"
            else "failed"
        )
        if payload.get("status") != expected_payload_status:
            raise ValueError("Core refresh payload status does not match its event type.")
        if (
            task["status"] != TaskStatus.SUCCEEDED.value
            or task["attempt"] != expected_attempt
        ):
            raise ValueError(
                "Core operation refresh requires the succeeded current Task attempt."
            )
        existing = connection.execute(
            "SELECT event_id, event_type, payload_json, created_at "
            "FROM task_events WHERE task_id = ? AND event_type = ? "
            "AND payload_json ->> 'refresh_key' = ? "
            "ORDER BY event_id DESC LIMIT 1",
            (task_id, event_type, refresh_key),
        ).fetchone()
        if existing is not None:
            return {
                "event_id": existing["event_id"],
                "task_id": task_id,
                "engagement_id": task["engagement_id"],
                "event_type": existing["event_type"],
                "payload": _json_load(existing["payload_json"]),
                "created_at": existing["created_at"],
                "duplicate": True,
            }
        row = connection.execute(
            "INSERT INTO task_events (task_id, event_type, from_status, to_status, "
            "actor, payload_json, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING event_id",
            (
                task_id,
                event_type,
                TaskStatus.SUCCEEDED.value,
                TaskStatus.SUCCEEDED.value,
                normalized_actor,
                payload_json,
                now.isoformat(),
            ),
        ).fetchone()
    return {
        "event_id": row["event_id"],
        "task_id": task_id,
        "engagement_id": task["engagement_id"],
        "event_type": event_type,
        "payload": payload,
        "created_at": now,
        "duplicate": False,
    }


def list_engagement_core_operation_refreshes(
    engagement_id: str,
    *,
    limit: int = 200,
    before_event_id: int | None = None,
) -> list[dict[str, object]]:
    """List a stable page of Worker refresh events with authoritative Task state.

    before_event_id is a keyset cursor, not an offset. New events inserted
    while a caller is paging therefore cannot shift already-read rows.
    """
    bounded_limit = max(1, min(limit, 200))
    if before_event_id is not None and (
        isinstance(before_event_id, bool)
        or not isinstance(before_event_id, int)
        or before_event_id < 1
    ):
        raise ValueError("Discovery refresh cursor must be a positive event ID.")
    cursor_clause = " AND e.event_id < ?" if before_event_id is not None else ""
    parameters: tuple[object, ...] = (
        (engagement_id, before_event_id, bounded_limit)
        if before_event_id is not None
        else (engagement_id, bounded_limit)
    )
    with _connect() as connection:
        rows = connection.execute(
            "SELECT e.event_id, e.task_id, e.event_type, e.actor, e.payload_json, "
            "e.created_at, t.task_type, t.status AS task_status, t.attempt AS task_attempt "
            "FROM task_events e "
            "JOIN tasks t ON t.task_id = e.task_id "
            "WHERE t.engagement_id = ? AND e.event_type IN "
            "('core_operation_candidates_refreshed', "
            "'core_operation_candidates_refresh_failed')"
            + cursor_clause
            + " ORDER BY e.event_id DESC LIMIT ?",
            parameters,
        ).fetchall()
    return [
        {
            "event_id": row["event_id"],
            "task_id": row["task_id"],
            "event_type": row["event_type"],
            "actor": row["actor"],
            "payload": _json_load(row["payload_json"]),
            "created_at": row["created_at"],
            "task_type": row["task_type"],
            "task_status": row["task_status"],
            "task_attempt": row["task_attempt"],
        }
        for row in rows
    ]


def list_all_engagement_core_operation_refreshes(
    engagement_id: str, *, max_events: int = 10_000
) -> list[dict[str, object]]:
    """Read the complete bounded refresh history using stable keyset pages.

    Refuse to build a silently incomplete Discovery projection when an
    Engagement exceeds the safety bound; callers can report the limit clearly.
    """
    if isinstance(max_events, bool) or not isinstance(max_events, int) or max_events < 1:
        raise ValueError("Discovery refresh history bound must be a positive integer.")
    events: list[dict[str, object]] = []
    cursor: int | None = None
    while True:
        remaining = max_events - len(events)
        page = list_engagement_core_operation_refreshes(
            engagement_id,
            limit=min(200, remaining),
            before_event_id=cursor,
        )
        if not page:
            return events
        events.extend(page)
        cursor_value = page[-1].get("event_id")
        if not isinstance(cursor_value, int) or isinstance(cursor_value, bool):
            raise RuntimeError("Discovery refresh history contains an invalid event cursor.")
        cursor = cursor_value
        if len(page) < min(200, remaining):
            return events
        if len(events) == max_events:
            overflow = list_engagement_core_operation_refreshes(
                engagement_id, limit=1, before_event_id=cursor
            )
            if overflow:
                raise ValueError(
                    f"Discovery refresh history exceeds the {max_events}-event safety bound."
                )
            return events


def save_campaign_discovery_snapshot(
    engagement_id: str,
    snapshot: dict[str, object],
    *,
    created_by: str = "operator",
) -> dict[str, object]:
    """Append a content-addressed, immutable campaign Discovery snapshot.

    An unchanged refresh reuses the latest revision. The row lock serializes
    concurrent refreshes so revisions remain monotonic within one Engagement.
    """
    actor = created_by.strip()
    if not actor or len(actor) > 256:
        raise ValueError("Discovery snapshot actor must contain 1 to 256 characters.")
    if not isinstance(snapshot, dict) or snapshot.get("engagement_id") != engagement_id:
        raise ValueError("Discovery snapshot must match its Engagement.")
    try:
        payload = json.dumps(
            snapshot, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
            allow_nan=False, default=str,
        )
    except (TypeError, ValueError) as exc:
        raise ValueError("Discovery snapshot must contain finite JSON values only.") from exc
    payload_bytes = payload.encode("utf-8")
    if len(payload_bytes) > 5_000_000:
        raise ValueError("Discovery snapshot exceeds the 5 MB persistence limit.")
    digest = hashlib.sha256(payload_bytes).hexdigest()
    now = datetime.now(UTC)
    with _connect() as connection:
        engagement = connection.execute(
            "SELECT status FROM engagements WHERE engagement_id = ? FOR UPDATE",
            (engagement_id,),
        ).fetchone()
        if engagement is None:
            raise ValueError("Discovery Engagement was not found.")
        if engagement["status"] != "active":
            raise ValueError("Discovery snapshots require an active Engagement.")
        latest = connection.execute(
            "SELECT * FROM campaign_discovery_snapshots "
            "WHERE engagement_id = ? ORDER BY revision DESC LIMIT 1",
            (engagement_id,),
        ).fetchone()
        if latest is not None and latest["snapshot_sha256"] == digest:
            return _campaign_discovery_snapshot_record(latest, duplicate=True)
        revision_row = connection.execute(
            "SELECT COALESCE(MAX(revision), 0) + 1 AS next_revision "
            "FROM campaign_discovery_snapshots WHERE engagement_id = ?",
            (engagement_id,),
        ).fetchone()
        revision = int(revision_row["next_revision"])
        snapshot_id = str(uuid4())
        connection.execute(
            """
            INSERT INTO campaign_discovery_snapshots (
                snapshot_id, engagement_id, revision, snapshot_json,
                snapshot_sha256, created_by, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (snapshot_id, engagement_id, revision, payload, digest, actor, now),
        )
        row = connection.execute(
            "SELECT * FROM campaign_discovery_snapshots WHERE snapshot_id = ?",
            (snapshot_id,),
        ).fetchone()
    return _campaign_discovery_snapshot_record(row, duplicate=False)


def _campaign_discovery_snapshot_record(
    row: Any, *, duplicate: bool = False
) -> dict[str, object]:
    snapshot = _json_load(row["snapshot_json"])
    payload = json.dumps(
        snapshot, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
        allow_nan=False, default=str,
    ).encode("utf-8")
    if hashlib.sha256(payload).hexdigest() != row["snapshot_sha256"]:
        raise RuntimeError("Stored campaign Discovery snapshot failed SHA-256 integrity.")
    created_at = row["created_at"]
    return {
        "snapshot_id": row["snapshot_id"],
        "engagement_id": row["engagement_id"],
        "revision": row["revision"],
        "snapshot": snapshot,
        "snapshot_sha256": row["snapshot_sha256"],
        "created_by": row["created_by"],
        "created_at": created_at.isoformat() if isinstance(created_at, datetime) else created_at,
        "duplicate": duplicate,
    }


def get_campaign_discovery_snapshot(
    engagement_id: str, snapshot_id: str
) -> dict[str, object] | None:
    """Load one immutable Discovery snapshot within its owning Engagement."""
    with _connect() as connection:
        row = connection.execute(
            "SELECT * FROM campaign_discovery_snapshots "
            "WHERE engagement_id = ? AND snapshot_id = ?",
            (engagement_id, snapshot_id),
        ).fetchone()
    return _campaign_discovery_snapshot_record(row) if row is not None else None



def get_campaign_discovery_snapshot_by_revision(
    engagement_id: str, revision: int
) -> dict[str, object] | None:
    """Load one Discovery revision by its monotonic Engagement-local number."""
    if isinstance(revision, bool) or not isinstance(revision, int) or revision < 1:
        raise ValueError("Discovery snapshot revision must be a positive integer.")
    with _connect() as connection:
        row = connection.execute(
            "SELECT * FROM campaign_discovery_snapshots "
            "WHERE engagement_id = ? AND revision = ?",
            (engagement_id, revision),
        ).fetchone()
    return _campaign_discovery_snapshot_record(row) if row is not None else None



def get_latest_campaign_discovery_snapshot(
    engagement_id: str,
) -> dict[str, object] | None:
    """Load the newest persisted Discovery state for an Engagement."""
    with _connect() as connection:
        row = connection.execute(
            "SELECT * FROM campaign_discovery_snapshots "
            "WHERE engagement_id = ? ORDER BY revision DESC LIMIT 1",
            (engagement_id,),
        ).fetchone()
    return _campaign_discovery_snapshot_record(row) if row is not None else None


def list_campaign_discovery_snapshots(
    engagement_id: str, *, limit: int = 50
) -> list[dict[str, object]]:
    """List bounded immutable Discovery history, newest first."""
    bounded = max(1, min(limit, 200))
    with _connect() as connection:
        rows = connection.execute(
            "SELECT snapshot_id, engagement_id, revision, snapshot_sha256, "
            "created_by, created_at FROM campaign_discovery_snapshots "
            "WHERE engagement_id = ? ORDER BY revision DESC LIMIT ?",
            (engagement_id, bounded),
        ).fetchall()
    return [
        {
            "snapshot_id": row["snapshot_id"],
            "engagement_id": row["engagement_id"],
            "revision": row["revision"],
            "snapshot_sha256": row["snapshot_sha256"],
            "created_by": row["created_by"],
            "created_at": (
                row["created_at"].isoformat()
                if isinstance(row["created_at"], datetime)
                else row["created_at"]
            ),
        }
        for row in rows
    ]


def record_task_output_chunk(
    task_id: str, *, expected_attempt: int, worker_id: str,
    stream: str, chunk: str, truncated: bool = False,
) -> int | None:
    """Append one bounded stdout/stderr chunk for the currently leased Task."""
    normalized_worker = worker_id.strip()
    if not normalized_worker or len(normalized_worker) > 128:
        raise ValueError("Worker ID must contain 1 to 128 characters.")
    if stream not in {"stdout", "stderr"}:
        raise ValueError("Task output stream must be stdout or stderr.")
    if not isinstance(chunk, str) or len(chunk.encode("utf-8")) > 16384:
        raise ValueError("Task output chunk must be UTF-8 text no larger than 16 KiB.")
    if not chunk and not truncated:
        return None
    if (
        isinstance(expected_attempt, bool)
        or not isinstance(expected_attempt, int)
        or expected_attempt < 1
    ):
        raise ValueError("Expected worker attempt must be a positive integer.")
    now = datetime.now(UTC)
    with _connect() as connection:
        task = connection.execute(
            "SELECT status, attempt, worker_id, lease_expires_at FROM tasks "
            "WHERE task_id = ? FOR UPDATE", (task_id,),
        ).fetchone()
        if task is None:
            raise ValueError(f"Unknown task: {task_id}")
        if (
            task["status"] not in {
                TaskStatus.RUNNING.value, TaskStatus.CANCELLATION_REQUESTED.value
            }
            or task["attempt"] != expected_attempt
            or task["worker_id"] != normalized_worker
            or task["lease_expires_at"] is None
            or task["lease_expires_at"] <= now
        ):
            raise ValueError("Task output writer does not own the active worker lease.")
        cursor = connection.execute(
            "INSERT INTO task_events (task_id, event_type, from_status, to_status, "
            "actor, payload_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?) "
            "RETURNING event_id",
            (
                task_id, "poc_output", task["status"], task["status"], normalized_worker,
                json.dumps({
                    "stream": stream, "chunk": chunk, "truncated": truncated,
                    "attempt": expected_attempt,
                }, ensure_ascii=False), now.isoformat(),
            ),
        )
        return int(cursor.fetchone()["event_id"])


def list_task_events(
    task_id: str, *, limit: int = 200, after_event_id: int = 0
) -> list[TaskEventRecord]:
    """Return append-only task events after a cursor, in chronological order."""
    bounded_limit = max(1, min(limit, 1000))
    if (
        isinstance(after_event_id, bool)
        or not isinstance(after_event_id, int)
        or after_event_id < 0
    ):
        raise ValueError("Task event cursor must be a non-negative integer.")
    with _connect() as connection:
        rows = connection.execute(
            """
            SELECT event_id, task_id, event_type, from_status, to_status,
                   actor, payload_json, created_at
            FROM task_events WHERE task_id = ? AND event_id > ?
            ORDER BY event_id LIMIT ?
            """,
            (task_id, after_event_id, bounded_limit),
        ).fetchall()
    return [
        TaskEventRecord(
            event_id=row["event_id"],
            task_id=row["task_id"],
            event_type=row["event_type"],
            from_status=row["from_status"],
            to_status=row["to_status"],
            actor=row["actor"],
            payload=_json_load(row["payload_json"]),
            created_at=row["created_at"],
        )
        for row in rows
    ]




def _access_context_from_row(row: Any) -> AccessContextRecord:
    """Deserialize a persisted Access Context without exposing credential material."""
    return AccessContextRecord(
        session_id=row["session_id"],
        engagement_id=row["engagement_id"],
        asset_id=row["asset_id"],
        principal=row["principal"],
        method=row["method"],
        privilege=row["privilege"],
        state=row["state"],
        source=row["source"],
        actor=row["actor"],
        observed_at=row["observed_at"],
        last_verified_at=row["last_verified_at"],
        evidence_record_ids=tuple(_json_load(row["evidence_record_ids"])),
        context=_json_load(row["context_json"]),
    )


def create_access_context(record: AccessContextRecord, *, reason: str) -> AccessContextRecord:
    """Persist an operator-observed access context and its immutable initial event."""
    normalized_reason = reason.strip()
    if not normalized_reason or len(normalized_reason) > 2000:
        raise ValueError("Access Context creation requires a reason of 1 to 2000 characters.")
    if record.state != "observed":
        raise ValueError("A new Access Context must start in observed state.")
    if len(set(record.evidence_record_ids)) != len(record.evidence_record_ids):
        raise ValueError("Access Context evidence references cannot contain duplicates.")
    if len(record.evidence_record_ids) > 64:
        raise ValueError("Access Context can reference at most 64 evidence records.")
    now = datetime.now(UTC)
    with _connect() as connection:
        engagement = connection.execute(
            "SELECT status FROM engagements WHERE engagement_id = ? FOR UPDATE",
            (record.engagement_id,),
        ).fetchone()
        if engagement is None or engagement["status"] != "active":
            raise ValueError("Access Context requires an active Engagement.")
        if record.asset_id is not None:
            asset = connection.execute(
                "SELECT 1 FROM engagement_assets WHERE engagement_id = ? AND asset_id = ?",
                (record.engagement_id, record.asset_id),
            ).fetchone()
            if asset is None:
                raise ValueError("Access Context asset must belong to the same Engagement.")
        if record.evidence_record_ids:
            evidence_rows = connection.execute(
                """
                SELECT record_id FROM evidence_records
                WHERE engagement_id = ?
                  AND record_id = ANY(CAST(? AS VARCHAR(36)[]))
                """,
                (record.engagement_id, list(record.evidence_record_ids)),
            ).fetchall()
            if {row["record_id"] for row in evidence_rows} != set(record.evidence_record_ids):
                raise ValueError(
                    "Every Access Context evidence reference must belong to the same Engagement."
                )
        connection.execute(
            """
            INSERT INTO access_contexts (
                session_id, engagement_id, asset_id, principal, method, privilege,
                state, source, actor, observed_at, last_verified_at,
                evidence_record_ids, context_json, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record.session_id, record.engagement_id, record.asset_id,
                record.principal, record.method, record.privilege, record.state,
                record.source, record.actor, record.observed_at,
                record.last_verified_at,
                json.dumps(list(record.evidence_record_ids)),
                json.dumps(record.context, ensure_ascii=False, allow_nan=False),
                now, now,
            ),
        )
        connection.execute(
            """
            INSERT INTO access_context_events (
                event_id, engagement_id, session_id, from_state, to_state,
                actor, reason, created_at
            ) VALUES (?, ?, ?, NULL, ?, ?, ?, ?)
            """,
            (str(uuid4()), record.engagement_id, record.session_id,
             record.state, record.actor, normalized_reason, now),
        )
    return get_access_context(record.engagement_id, record.session_id) or record


def get_access_context(engagement_id: str, session_id: str) -> AccessContextRecord | None:
    """Retrieve one Access Context strictly within its Engagement."""
    with _connect() as connection:
        row = connection.execute(
            "SELECT * FROM access_contexts WHERE engagement_id = ? AND session_id = ?",
            (engagement_id, session_id),
        ).fetchone()
    return _access_context_from_row(row) if row is not None else None


def list_access_contexts(
    engagement_id: str, *, state: AccessState | None = None, limit: int = 500
) -> list[AccessContextRecord]:
    """List access metadata in one Engagement, newest changes first."""
    bounded_limit = max(1, min(limit, 2000))
    with _connect() as connection:
        if state is None:
            rows = connection.execute(
                "SELECT * FROM access_contexts WHERE engagement_id = ? "
                "ORDER BY updated_at DESC, session_id LIMIT ?",
                (engagement_id, bounded_limit),
            ).fetchall()
        else:
            rows = connection.execute(
                "SELECT * FROM access_contexts WHERE engagement_id = ? AND state = ? "
                "ORDER BY updated_at DESC, session_id LIMIT ?",
                (engagement_id, state, bounded_limit),
            ).fetchall()
    return [_access_context_from_row(row) for row in rows]


def transition_access_context(
    engagement_id: str,
    session_id: str,
    requested_state: AccessState,
    *,
    actor: str,
    reason: str,
) -> AccessContextRecord:
    """Apply a guarded state transition while preserving append-only audit history."""
    normalized_actor = actor.strip()
    normalized_reason = reason.strip()
    if not normalized_actor or len(normalized_actor) > 256:
        raise ValueError("Access Context actor must contain 1 to 256 characters.")
    if not normalized_reason or len(normalized_reason) > 2000:
        raise ValueError("Access Context transition requires a reason of 1 to 2000 characters.")
    now = datetime.now(UTC)
    with _connect() as connection:
        row = connection.execute(
            "SELECT state FROM access_contexts "
            "WHERE engagement_id = ? AND session_id = ? FOR UPDATE",
            (engagement_id, session_id),
        ).fetchone()
        if row is None:
            raise ValueError("Access Context was not found in this Engagement.")
        current_state = row["state"]
        next_state = validate_access_state_transition(current_state, requested_state)
        connection.execute(
            """
            UPDATE access_contexts
            SET state = ?, actor = ?, last_verified_at = CASE
                WHEN ? = 'validated' THEN ? ELSE last_verified_at END,
                updated_at = ?
            WHERE engagement_id = ? AND session_id = ?
            """,
            (next_state, normalized_actor, next_state, now, now, engagement_id, session_id),
        )
        connection.execute(
            """
            INSERT INTO access_context_events (
                event_id, engagement_id, session_id, from_state, to_state,
                actor, reason, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (str(uuid4()), engagement_id, session_id, current_state,
             next_state, normalized_actor, normalized_reason, now),
        )
    updated = get_access_context(engagement_id, session_id)
    if updated is None:
        raise RuntimeError("Updated Access Context could not be loaded.")
    return updated


def list_access_context_events(
    engagement_id: str, session_id: str
) -> list[dict[str, Any]]:
    """Return immutable lifecycle history for one Engagement-scoped context."""
    with _connect() as connection:
        rows = connection.execute(
            """
            SELECT event_id, engagement_id, session_id, from_state, to_state,
                   actor, reason, created_at
            FROM access_context_events
            WHERE engagement_id = ? AND session_id = ?
            ORDER BY created_at, event_id
            """,
            (engagement_id, session_id),
        ).fetchall()
    return [dict(row) for row in rows]


def append_evidence_record(
    engagement_id: str,
    *,
    subject_kind: EvidenceSubjectKind,
    subject_id: str,
    evidence_kind: str,
    outcome: str,
    source: str,
    actor: str,
    source_version: str | None = None,
    task_id: str | None = None,
    source_ref: str | None = None,
    artifact_id: str | None = None,
    artifact_sha256: str | None = None,
    observed_at: datetime | None = None,
    context: dict[str, object] | None = None,
    supersedes_id: str | None = None,
) -> EvidenceRecord:
    """Append one evidence record after validating its engagement and artifact provenance."""
    normalized_actor = actor.strip()
    normalized_source = source.strip()
    normalized_subject_id = subject_id.strip()
    if not normalized_actor or len(normalized_actor) > 256:
        raise ValueError("Evidence actor must contain 1 to 256 characters.")
    if not normalized_source or len(normalized_source) > 128:
        raise ValueError("Evidence source must contain 1 to 128 characters.")
    if not normalized_subject_id or len(normalized_subject_id) > 128:
        raise ValueError("Evidence subject ID must contain 1 to 128 characters.")
    if outcome == "validated" and evidence_kind != "validation":
        raise ValueError("Validated evidence must use the validation evidence kind.")
    if outcome == "contradicted" and evidence_kind != "contradiction":
        raise ValueError("Contradicted evidence must use the contradiction evidence kind.")
    if context is not None and not isinstance(context, dict):
        raise ValueError("Evidence context must be a JSON object.")
    context_payload = context or {}
    try:
        context_json = json.dumps(
            context_payload, ensure_ascii=False, allow_nan=False, separators=(",", ":")
        )
    except (TypeError, ValueError) as exc:
        raise ValueError("Evidence context must contain finite JSON values only.") from exc
    if len(context_json.encode("utf-8")) > 65_536:
        raise ValueError("Evidence context cannot exceed 64 KiB.")
    now = datetime.now(UTC)
    record_id = str(uuid4())
    normalized_task_id = task_id
    artifact_digest: str | None = None
    artifact_size: int | None = None
    artifact_attempt: int | None = None

    with _connect() as connection:
        engagement = connection.execute(
            "SELECT status FROM engagements WHERE engagement_id = ?", (engagement_id,)
        ).fetchone()
        if engagement is None:
            raise ValueError("Evidence engagement does not exist.")
        if engagement["status"] != "active":
            raise ValueError("Evidence records require an active engagement.")

        subject_assets: list[str] = []
        if subject_kind == "asset":
            subject = connection.execute(
                """
                SELECT asset.canonical_value, asset.asset_type
                FROM assets AS asset
                JOIN engagement_assets AS linked ON linked.asset_id = asset.asset_id
                WHERE linked.engagement_id = ? AND asset.asset_id = ?
                """,
                (engagement_id, normalized_subject_id),
            ).fetchone()
            if subject is None:
                raise ValueError("Evidence asset subject must exist in the same engagement.")
            value = str(subject["canonical_value"])
            if subject["asset_type"] == "url":
                value = urlsplit(value).hostname or value
            subject_assets = [f"host:{value}"]
        elif subject_kind == "relationship":
            subject = connection.execute(
                """
                SELECT source.canonical_value AS source_value,
                       source.asset_type AS source_type,
                       target.canonical_value AS target_value,
                       target.asset_type AS target_type
                FROM asset_relationships AS relationship
                JOIN assets AS source ON source.asset_id = relationship.source_asset_id
                JOIN assets AS target ON target.asset_id = relationship.target_asset_id
                WHERE relationship.engagement_id = ?
                    AND relationship.relationship_id = ?
                """,
                (engagement_id, normalized_subject_id),
            ).fetchone()
            if subject is None:
                raise ValueError(
                    "Evidence relationship subject must exist in the same engagement."
                )
            for prefix in ("source", "target"):
                value = str(subject[f"{prefix}_value"])
                if subject[f"{prefix}_type"] == "url":
                    value = urlsplit(value).hostname or value
                subject_assets.append(f"host:{value}")
        elif subject_kind == "finding":
            subject = connection.execute(
                """
                SELECT finding_json FROM engagement_findings
                WHERE engagement_id = ? AND finding_id = ?
                """,
                (engagement_id, normalized_subject_id),
            ).fetchone()
            if subject is None:
                raise ValueError("Evidence finding subject must exist in the same engagement.")
            finding = Finding.model_validate(_json_load(subject["finding_json"]))
            subject_assets = affected_asset_references(finding)
            if not subject_assets:
                raise ValueError("Evidence finding has no explicit target binding.")
        elif subject_kind == "path_claim":
            subject = connection.execute(
                """
                SELECT claim.impact_objective, asset.canonical_value, asset.asset_type
                FROM attack_path_claims AS claim
                JOIN engagement_assets AS linked
                    ON linked.engagement_id = claim.engagement_id
                    AND linked.asset_id = claim.terminal_asset_id
                JOIN assets AS asset ON asset.asset_id = linked.asset_id
                WHERE claim.engagement_id = ? AND claim.claim_id = ?
                """,
                (engagement_id, normalized_subject_id),
            ).fetchone()
            if subject is None:
                raise ValueError("Evidence path claim must exist in the same engagement.")
            value = str(subject["canonical_value"])
            if subject["asset_type"] == "url":
                value = urlsplit(value).hostname or value
            subject_assets = [f"host:{value}"]
            if outcome == "validated" and (
                evidence_kind != "validation"
                or context_payload.get("impact_objective") != subject["impact_objective"]
            ):
                raise ValueError(
                    "Validated path-claim evidence must match the declared impact objective."
                )
        else:
            raise ValueError("Unsupported evidence subject kind.")

        if artifact_id is not None:
            artifact = connection.execute(
                """
                SELECT artifact_id, task_id, content, sha256, size_bytes, attempt
                FROM task_artifacts
                WHERE artifact_id = ? AND engagement_id = ?
                """,
                (artifact_id, engagement_id),
            ).fetchone()
            if artifact is None:
                raise ValueError(
                    "Evidence artifact must belong to a task in the same engagement."
                )
            if normalized_task_id is not None and normalized_task_id != artifact["task_id"]:
                raise ValueError("Evidence task ID does not match the referenced artifact.")
            content = artifact["content"]
            if (
                not isinstance(content, (bytes, bytearray, memoryview))
                or len(content) != artifact["size_bytes"]
                or hashlib.sha256(bytes(content)).hexdigest() != artifact["sha256"]
            ):
                raise ValueError("Evidence artifact failed its SHA-256 integrity check.")
            artifact_digest = str(artifact["sha256"])
            artifact_size = int(artifact["size_bytes"])
            artifact_attempt = artifact["attempt"]
            if artifact_sha256 is None or artifact_sha256 != artifact_digest:
                raise ValueError("Evidence artifact SHA-256 does not match stored content.")
            normalized_task_id = str(artifact["task_id"])
        elif artifact_sha256 is not None:
            raise ValueError("Evidence artifact digest requires an artifact ID.")

        if outcome == "validated" and (
            artifact_id is None or normalized_task_id is None
        ):
            raise ValueError(
                "Validated evidence requires an immutable Task Artifact."
            )

        if normalized_task_id is not None:
            task = connection.execute(
                """
                SELECT tasks.target, tasks.status, tasks.action, tasks.attempt,
                       scope_decisions.scope_request_json,
                       scope_decisions.scope_decision_json
                FROM tasks
                LEFT JOIN scope_decisions
                    ON scope_decisions.engagement_id = tasks.engagement_id
                    AND scope_decisions.decision_id = tasks.scope_decision_id
                WHERE tasks.task_id = ? AND tasks.engagement_id = ?
                """,
                (normalized_task_id, engagement_id),
            ).fetchone()
            if task is None:
                raise ValueError("Evidence task must belong to the same engagement.")
            if not _cwe_task_target_matches_assets(str(task["target"]), subject_assets):
                raise ValueError("Evidence task target does not match the evidence subject.")
            if outcome == "validated":
                if task["status"] != TaskStatus.SUCCEEDED.value:
                    raise ValueError("Validated evidence requires a succeeded task.")
                if artifact_attempt is None or artifact_attempt != task["attempt"]:
                    raise ValueError(
                        "Validated evidence requires an artifact from the Task's "
                        "successful current attempt."
                    )
                decision = (
                    _json_load(task["scope_decision_json"])
                    if task["scope_decision_json"] is not None else None
                )
                request = (
                    _json_load(task["scope_request_json"])
                    if task["scope_request_json"] is not None else None
                )
                if (
                    not isinstance(decision, dict)
                    or decision.get("allowed") is not True
                    or decision.get("scope_mode") != "scoped"
                    or decision.get("engagement_id") != engagement_id
                    or decision.get("policy_version") is None
                    or not isinstance(request, dict)
                    or request.get("engagement_id") != engagement_id
                    or request.get("target") != task["target"]
                    or request.get("action") != task["action"]
                ):
                    raise ValueError(
                        "Validated evidence requires a matching, allowed scoped Scope decision."
                    )

        if supersedes_id is not None:
            previous = connection.execute(
                """
                SELECT subject_kind, subject_id
                FROM evidence_records
                WHERE engagement_id = ? AND record_id = ?
                """,
                (engagement_id, supersedes_id),
            ).fetchone()
            if previous is None:
                raise ValueError("Superseded evidence record must exist in the same engagement.")
            if (
                previous["subject_kind"] != subject_kind
                or previous["subject_id"] != normalized_subject_id
            ):
                raise ValueError("Superseded evidence must refer to the same subject.")

        record = EvidenceRecord(
            record_id=record_id,
            engagement_id=engagement_id,
            subject_kind=subject_kind,
            subject_id=normalized_subject_id,
            evidence_kind=evidence_kind,
            outcome=outcome,
            source=normalized_source,
            source_version=source_version,
            task_id=normalized_task_id,
            source_ref=source_ref,
            artifact_id=artifact_id,
            artifact_sha256=artifact_digest,
            artifact_size_bytes=artifact_size,
            observed_at=observed_at or now,
            recorded_at=now,
            actor=normalized_actor,
            context=context_payload,
            supersedes_id=supersedes_id,
        )
        connection.execute(
            """
            INSERT INTO evidence_records (
                record_id, engagement_id, subject_kind, subject_id, evidence_kind,
                outcome, source, source_version, task_id, source_ref, artifact_id,
                artifact_sha256, artifact_size_bytes, observed_at, recorded_at,
                actor, context_json, supersedes_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record.record_id, record.engagement_id, record.subject_kind,
                record.subject_id, record.evidence_kind, record.outcome, record.source,
                record.source_version, record.task_id, record.source_ref,
                record.artifact_id, record.artifact_sha256, record.artifact_size_bytes,
                record.observed_at, record.recorded_at, record.actor, context_json,
                record.supersedes_id,
            ),
        )
    return record


def get_engagement_evidence_record(
    engagement_id: str, record_id: str
) -> EvidenceRecord | None:
    """Retrieve one evidence record without crossing its engagement boundary."""
    with _connect() as connection:
        row = connection.execute(
            "SELECT * FROM evidence_records WHERE engagement_id = ? AND record_id = ?",
            (engagement_id, record_id),
        ).fetchone()
    if row is None:
        return None
    return EvidenceRecord(
        **{
            **dict(row),
            "context": _json_load(row["context_json"]),
        }
    )


def list_engagement_evidence_records(
    engagement_id: str,
    *,
    subject_kind: EvidenceSubjectKind | None = None,
    subject_id: str | None = None,
    limit: int | None = 500,
) -> list[EvidenceRecord]:
    """List append-only evidence history, optionally filtered by subject kind or ID."""
    if subject_id is not None and subject_kind is None:
        raise ValueError("Evidence subject ID requires a subject kind.")
    where = "engagement_id = ?"
    parameters: tuple[object, ...] = (engagement_id,)
    if subject_kind is not None:
        where += " AND subject_kind = ?"
        parameters += (subject_kind,)
    if subject_id is not None:
        where += " AND subject_id = ?"
        parameters += (subject_id,)
    query = f"""
        SELECT * FROM evidence_records
        WHERE {where}
        ORDER BY recorded_at, record_id
    """
    if limit is not None:
        query += " LIMIT ?"
        parameters += (max(1, min(limit, 2000)),)
    with _connect() as connection:
        rows = connection.execute(query, parameters).fetchall()
    return [
        EvidenceRecord(
            **{
                **dict(row),
                "context": _json_load(row["context_json"]),
            }
        )
        for row in rows
    ]

def create_attack_path_claim(
    engagement_id: str,
    *,
    source_asset_id: str,
    terminal_asset_id: str,
    relationship_ids: list[str],
    impact_objective: str,
    created_by: str = "operator",
) -> AttackPathClaim:
    """Persist an immutable ordered path claim after validating every endpoint."""
    normalized_actor = created_by.strip()
    normalized_objective = impact_objective.strip()
    if not normalized_actor or len(normalized_actor) > 256:
        raise ValueError("Path claim actor must contain 1 to 256 characters.")
    if not normalized_objective or len(normalized_objective) > 512:
        raise ValueError("Path claim impact objective must contain 1 to 512 characters.")
    if not 1 <= len(relationship_ids) <= 64:
        raise ValueError("Path claim must contain between 1 and 64 relationships.")
    if any(not isinstance(item, str) or not item.strip() for item in relationship_ids):
        raise ValueError("Path claim relationship IDs must be non-empty strings.")
    if len(set(relationship_ids)) != len(relationship_ids):
        raise ValueError("Path claim cannot contain duplicate relationship IDs.")
    if source_asset_id == terminal_asset_id:
        raise ValueError("Path claim source and terminal assets must be different.")

    claim_id = str(uuid4())
    created_at = datetime.now(UTC)
    with _connect() as connection:
        engagement = connection.execute(
            "SELECT status FROM engagements WHERE engagement_id = ?",
            (engagement_id,),
        ).fetchone()
        if engagement is None:
            raise ValueError("Path claim engagement does not exist.")
        if engagement["status"] != "active":
            raise ValueError("Path claims require an active engagement.")

        endpoint_rows = connection.execute(
            """
            SELECT asset_id FROM engagement_assets
            WHERE engagement_id = ?
                AND asset_id = ANY(CAST(? AS VARCHAR(36)[]))
            """,
            (engagement_id, [source_asset_id, terminal_asset_id]),
        ).fetchall()
        if {row["asset_id"] for row in endpoint_rows} != {
            source_asset_id, terminal_asset_id
        }:
            raise ValueError("Path claim endpoint asset must belong to the same engagement.")

        relationship_rows = connection.execute(
            """
            SELECT relationship_id, source_asset_id, target_asset_id
            FROM asset_relationships
            WHERE engagement_id = ?
                AND relationship_id = ANY(CAST(? AS VARCHAR(36)[]))
            """,
            (engagement_id, relationship_ids),
        ).fetchall()
        relationships_by_id = {
            row["relationship_id"]: row for row in relationship_rows
        }
        if len(relationships_by_id) != len(relationship_ids):
            raise ValueError("Path claim relationship must belong to the same engagement.")

        expected_source = source_asset_id
        for relationship_id in relationship_ids:
            relationship = relationships_by_id[relationship_id]
            if relationship["source_asset_id"] != expected_source:
                raise ValueError(
                    "Path claim relationships must be ordered and endpoint-contiguous."
                )
            expected_source = str(relationship["target_asset_id"])
        if expected_source != terminal_asset_id:
            raise ValueError(
                "Path claim relationship sequence must terminate at terminal_asset_id."
            )

        claim = AttackPathClaim(
            claim_id=claim_id,
            engagement_id=engagement_id,
            source_asset_id=source_asset_id,
            terminal_asset_id=terminal_asset_id,
            relationship_ids=relationship_ids,
            impact_objective=normalized_objective,
            created_at=created_at,
            created_by=normalized_actor,
        )
        connection.execute(
            """
            INSERT INTO attack_path_claims (
                claim_id, engagement_id, source_asset_id, terminal_asset_id,
                relationship_ids, impact_objective, created_at, created_by
            ) VALUES (?, ?, ?, ?, CAST(? AS VARCHAR(36)[]), ?, ?, ?)
            """,
            (
                claim.claim_id, claim.engagement_id, claim.source_asset_id,
                claim.terminal_asset_id, list(claim.relationship_ids), claim.impact_objective,
                claim.created_at, claim.created_by,
            ),
        )
    return claim

def _attack_path_claim_from_row(row: Any) -> AttackPathClaim:
    return AttackPathClaim(
        claim_id=row["claim_id"],
        engagement_id=row["engagement_id"],
        source_asset_id=row["source_asset_id"],
        terminal_asset_id=row["terminal_asset_id"],
        relationship_ids=tuple(row["relationship_ids"]),
        impact_objective=row["impact_objective"],
        created_at=row["created_at"],
        created_by=row["created_by"],
    )


def get_engagement_attack_path_claim(
    engagement_id: str, claim_id: str
) -> AttackPathClaim | None:
    """Get one immutable path claim without crossing engagement boundaries."""
    with _connect() as connection:
        row = connection.execute(
            """
            SELECT * FROM attack_path_claims
            WHERE engagement_id = ? AND claim_id = ?
            """,
            (engagement_id, claim_id),
        ).fetchone()
    return _attack_path_claim_from_row(row) if row is not None else None


def list_engagement_attack_path_claims(
    engagement_id: str, *, limit: int = 200
) -> list[AttackPathClaim]:
    """List immutable path claims for one engagement."""
    bounded_limit = max(1, min(limit, 1000))
    with _connect() as connection:
        rows = connection.execute(
            """
            SELECT * FROM attack_path_claims
            WHERE engagement_id = ?
            ORDER BY created_at, claim_id
            LIMIT ?
            """,
            (engagement_id, bounded_limit),
        ).fetchall()
    return [_attack_path_claim_from_row(row) for row in rows]


def count_engagement_attack_path_claims(engagement_id: str) -> int:
    """Count all immutable path claims for one engagement."""
    with _connect() as connection:
        row = connection.execute(
            "SELECT COUNT(*) AS total FROM attack_path_claims WHERE engagement_id = ?",
            (engagement_id,),
        ).fetchone()
    return int(row["total"])


def _filter_current_attempt_validated_evidence_records(
    engagement_id: str, records: list[EvidenceRecord]
) -> list[EvidenceRecord]:
    """Fail closed for validated evidence backed by stale or unknown Task attempts."""
    validated = [record for record in records if record.outcome == "validated"]
    if not validated:
        return records
    record_ids = [record.record_id for record in validated]
    eligible: set[str] = set()
    # Read only immutable provenance metadata, never load potentially large
    # artifact bodies while building an Attack Path or Graph projection.
    for offset in range(0, len(record_ids), 500):
        batch = record_ids[offset:offset + 500]
        placeholders = ", ".join("?" for _ in batch)
        with _connect() as connection:
            rows = connection.execute(
                f"""
                SELECT evidence.record_id, evidence.artifact_sha256,
                       evidence.artifact_size_bytes,
                       artifact.attempt AS artifact_attempt, artifact.sha256,
                       artifact.size_bytes, tasks.attempt AS task_attempt,
                       tasks.status AS task_status
                FROM evidence_records AS evidence
                JOIN task_artifacts AS artifact
                  ON artifact.artifact_id = evidence.artifact_id
                 AND artifact.task_id = evidence.task_id
                 AND artifact.engagement_id = evidence.engagement_id
                JOIN tasks
                  ON tasks.task_id = evidence.task_id
                 AND tasks.engagement_id = evidence.engagement_id
                WHERE evidence.engagement_id = ?
                  AND evidence.outcome = 'validated'
                  AND evidence.record_id IN ({placeholders})
                """,
                (engagement_id, *batch),
            ).fetchall()
        for row in rows:
            if (
                row["task_status"] == TaskStatus.SUCCEEDED.value
                and row["artifact_attempt"] is not None
                and row["artifact_attempt"] == row["task_attempt"]
                and row["sha256"] == row["artifact_sha256"]
                and row["size_bytes"] == row["artifact_size_bytes"]
            ):
                eligible.add(str(row["record_id"]))
    return [
        record for record in records
        if record.outcome != "validated" or record.record_id in eligible
    ]



def evaluate_engagement_attack_path(
    engagement_id: str, claim_id: str
) -> AttackPathEvaluation:
    """Evaluate one persisted claim against its ordered relationships and evidence."""
    claim = get_engagement_attack_path_claim(engagement_id, claim_id)
    if claim is None:
        raise ValueError("Attack Path Claim does not exist in this engagement.")
    relationship_placeholders = ", ".join("?" for _ in claim.relationship_ids)
    relationship_parameters: tuple[object, ...] = (
        engagement_id,
        *claim.relationship_ids,
    )
    evidence_parameters: tuple[object, ...] = (
        engagement_id,
        *claim.relationship_ids,
        claim.claim_id,
    )
    with _connect() as connection:
        relationship_rows = connection.execute(
            f"""
            SELECT relationship_id, engagement_id, source_asset_id, target_asset_id,
                   relationship_type, source, source_ref, confidence, evidence_json,
                   observed_at, created_at, created_by
            FROM asset_relationships
            WHERE engagement_id = ?
              AND relationship_id IN ({relationship_placeholders})
            """,
            relationship_parameters,
        ).fetchall()
        evidence_rows = connection.execute(
            f"""
            SELECT * FROM evidence_records
            WHERE engagement_id = ?
              AND (
                (subject_kind = 'relationship'
                 AND subject_id IN ({relationship_placeholders}))
                OR (subject_kind = 'path_claim' AND subject_id = ?)
              )
            ORDER BY recorded_at, record_id
            """,
            evidence_parameters,
        ).fetchall()
    selected_relationships = [
        AssetRelationshipRecord(
            relationship_id=row["relationship_id"],
            engagement_id=row["engagement_id"],
            source_asset_id=row["source_asset_id"],
            target_asset_id=row["target_asset_id"],
            relationship_type=row["relationship_type"],
            source=row["source"],
            source_ref=row["source_ref"],
            confidence=row["confidence"],
            evidence=_json_load(row["evidence_json"]),
            observed_at=row["observed_at"],
            created_at=row["created_at"],
            created_by=row["created_by"],
        )
        for row in relationship_rows
    ]
    evidence_records = [
        EvidenceRecord(
            **{
                **dict(row),
                "context": _json_load(row["context_json"]),
            }
        )
        for row in evidence_rows
    ]
    evidence_records = _filter_current_attempt_validated_evidence_records(
        engagement_id, evidence_records
    )
    return evaluate_attack_path(claim, selected_relationships, evidence_records)


def get_engagement_attack_graph_projection(
    engagement_id: str, *, limit: int = 500
) -> AttackGraphProjection:
    """Load one complete evidence-derived graph projection for an engagement."""
    if not 1 <= limit <= 1000:
        raise ValueError("Attack Graph limit must be 1..1000.")
    if get_engagement(engagement_id) is None:
        raise ValueError("Engagement does not exist.")
    assets = list_assets(engagement_id)
    relationships = list_asset_relationships(engagement_id)
    claims = list_engagement_attack_path_claims(engagement_id, limit=limit)
    evidence_records = [
        record
        for subject_kind in ("asset", "relationship", "path_claim")
        for record in list_engagement_evidence_records(
            engagement_id,
            subject_kind=subject_kind,
            limit=None,
        )
    ]
    evidence_records = _filter_current_attempt_validated_evidence_records(
        engagement_id, evidence_records
    )
    # Evaluate all bounded claims against the already-loaded engagement snapshot.
    # Calling evaluate_engagement_attack_path here would issue several SQL queries
    # per claim and turn a 1,000-path report into thousands of round trips.
    evaluations = evaluate_attack_paths(claims, relationships, evidence_records)
    with _connect() as connection:
        finding_link_rows = connection.execute(
            """
            SELECT
                link.link_id,
                link.engagement_id,
                link.finding_id,
                link.asset_id,
                link.relationship_type,
                link.source,
                link.source_ref,
                link.confidence,
                link.evidence_json,
                finding.finding_json
            FROM finding_asset_links AS link
            JOIN engagement_findings AS finding
              ON finding.engagement_id = link.engagement_id
             AND finding.finding_id = link.finding_id
            WHERE link.engagement_id = ?
            ORDER BY link.created_at, link.link_id
            LIMIT ?
            """,
            (engagement_id, limit * 20),
        ).fetchall()
    finding_links = []
    for row in finding_link_rows:
        finding_data = _json_load(row["finding_json"])
        finding_links.append(
            {
                "link_id": row["link_id"],
                "engagement_id": row["engagement_id"],
                "finding_id": row["finding_id"],
                "asset_id": row["asset_id"],
                "relationship_type": row["relationship_type"],
                "source": row["source"],
                "source_ref": row["source_ref"],
                "confidence": row["confidence"],
                "evidence": _json_load(row["evidence_json"]),
                "finding_title": str(finding_data.get("title") or "Untitled finding"),
                "finding_severity": finding_data.get("severity"),
            }
        )
    return build_attack_graph_projection(
        engagement_id,
        assets=assets,
        relationships=relationships,
        evidence_records=evidence_records,
        claims=claims,
        evaluations=evaluations,
        finding_links=finding_links,
    )


def _cwe_task_target_matches_assets(
    task_target: str, affected_assets: list[str]
) -> bool:
    """Match a task target to explicit finding assets without guessing identity."""
    target = task_target.strip()
    if not target:
        return False

    target_network = None
    try:
        target_network = ipaddress.ip_network(target, strict=False)
    except ValueError:
        pass

    if target_network is not None:
        target_host = None
        target_port = None
    else:
        parsed_target = urlsplit(target if "://" in target else f"//{target}")
        try:
            target_host = parsed_target.hostname
            target_port = parsed_target.port
        except ValueError:
            return False
        if not target_host:
            return False

    def normalized_host(value: str) -> str:
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            return value.rstrip(".").casefold()

    asset_hosts: list[tuple[str, int | None]] = []
    for asset in affected_assets:
        value = asset.strip()
        if value.startswith("host:"):
            asset_hosts.append((value[5:], None))
        elif value.startswith("location:"):
            location = value[len("location:"):]
            parsed_location = urlsplit(
                location if "://" in location else f"//{location}"
            )
            try:
                if parsed_location.hostname:
                    asset_hosts.append((parsed_location.hostname, parsed_location.port))
            except ValueError:
                continue
        elif value.startswith("port:"):
            match = re.fullmatch(r"port:(\d+)/(.+)", value)
            if match:
                try:
                    port = int(match.group(1))
                except ValueError:
                    continue
                asset_hosts.append((match.group(2), port))

    if not asset_hosts:
        return False
    for asset_host, _asset_port in asset_hosts:
        if not asset_host:
            continue
        try:
            candidate_ip = ipaddress.ip_address(asset_host)
        except ValueError:
            candidate_ip = None
        if target_network is not None and candidate_ip is not None:
            try:
                host_matches = candidate_ip in target_network
            except TypeError:
                host_matches = False
        else:
            host_matches = (
                target_host is not None
                and normalized_host(target_host) == normalized_host(asset_host)
            )
        if not host_matches:
            continue
        expected_ports = {
            port for host, port in asset_hosts
            if port is not None
            and normalized_host(host) == normalized_host(asset_host)
        }
        if target_port is not None and expected_ports and target_port not in expected_ports:
            continue
        return True
    return False


def _validate_cwe_evidence_refs(
    connection: _ConnectionAdapter,
    engagement_id: str,
    finding_id: str,
    evidence_refs: list[str],
) -> None:
    """Require intact task evidence bound to the canonical Finding asset identity."""
    if not evidence_refs:
        raise ValueError("A validated CWE hypothesis requires at least one task artifact.")
    finding_row = connection.execute(
        """
        SELECT finding_json FROM engagement_findings
        WHERE engagement_id = ? AND finding_id = ?
        """,
        (engagement_id, finding_id),
    ).fetchone()
    if finding_row is None:
        raise ValueError("CWE hypothesis Finding is not present in the selected engagement.")
    finding = Finding.model_validate(_json_load(finding_row["finding_json"]))
    if not finding.host and not finding.matched_at:
        raise ValueError(
            "Validated CWE evidence requires a host or URL on the linked Finding."
        )
    canonical_assets = affected_asset_references(finding)
    if not canonical_assets:
        raise ValueError(
            "Validated CWE evidence requires an explicit host or URL on the linked Finding."
        )
    for reference in evidence_refs:
        parts = reference.split(":")
        if len(parts) != 3 or parts[0] != "task-artifact" or not all(parts[1:]):
            raise ValueError(
                "Validated CWE evidence references must use "
                "task-artifact:<task_id>:<artifact_id>."
            )
        task_id, artifact_id = parts[1:]
        artifact = connection.execute(
            """
            SELECT artifact.task_id, artifact.engagement_id, artifact.content,
                   artifact.sha256, artifact.size_bytes,
                   artifact.attempt AS artifact_attempt, tasks.attempt AS task_attempt,
                   tasks.status AS task_status, tasks.target AS task_target,
                   tasks.input_json AS task_input_json
            FROM task_artifacts AS artifact
            JOIN tasks ON tasks.task_id = artifact.task_id
                AND tasks.engagement_id = artifact.engagement_id
            WHERE artifact.task_id = ? AND artifact.artifact_id = ?
                AND artifact.engagement_id = ? AND tasks.engagement_id = ?
            """,
            (task_id, artifact_id, engagement_id, engagement_id),
        ).fetchone()
        if artifact is None:
            raise ValueError(
                "Validated CWE evidence must resolve to a task artifact in the same engagement."
            )
        if artifact["task_status"] != TaskStatus.SUCCEEDED.value:
            raise ValueError(
                "Validated CWE evidence must come from a succeeded Task."
            )
        if (
            artifact["artifact_attempt"] is None
            or artifact["artifact_attempt"] != artifact["task_attempt"]
        ):
            raise ValueError(
                "Validated CWE evidence must come from the Task's successful current attempt."
            )
        task_input = _json_load(artifact["task_input_json"])
        linked_finding_ids = (
            task_input.get("finding_ids", [])
            if isinstance(task_input, dict) else []
        )
        if finding_id not in linked_finding_ids:
            raise ValueError(
                "Validated CWE evidence Task must be explicitly linked to this Finding "
                "through input.finding_ids."
            )
        if not _cwe_task_target_matches_assets(
            artifact["task_target"], canonical_assets
        ):
            raise ValueError(
                "Validated CWE evidence task target does not match the Finding's affected assets."
            )
        content = artifact["content"]
        if (
            not isinstance(content, (bytes, bytearray, memoryview))
            or len(artifact["sha256"]) != 64
            or hashlib.sha256(bytes(content)).hexdigest() != artifact["sha256"]
            or len(content) != artifact["size_bytes"]
        ):
            raise ValueError("CWE evidence artifact failed its SHA-256 integrity check.")


def create_cwe_hypothesis(
    hypothesis: CweHypothesisRecord,
) -> CweHypothesisRecord:
    """Create one engagement-scoped CWE hypothesis linked to a canonical finding."""
    from vre.cwe_intelligence import normalize_cwe_id

    normalized_id = normalize_cwe_id(hypothesis.cwe_id)
    if normalized_id is None:
        raise ValueError("A valid CWE identifier is required.")
    if normalized_id != hypothesis.cwe_id:
        hypothesis = hypothesis.model_copy(update={"cwe_id": normalized_id})
    if not hypothesis.rationale.strip():
        raise ValueError("CWE mapping rationale is required.")
    if hypothesis.status == "validated" and hypothesis.contradictory_evidence_refs:
        raise ValueError(
            "A CWE hypothesis with unresolved contradictory evidence cannot be validated."
        )
    if hypothesis.status == "validated" and (
        hypothesis.confidence != "high" or not hypothesis.evidence_refs
    ):
        raise ValueError(
            "A validated CWE hypothesis requires high confidence and at least one "
            "evidence reference."
        )
    now = datetime.now(UTC)
    record = hypothesis.model_copy(update={"created_at": now, "updated_at": now})
    with _connect() as connection:
        engagement = connection.execute(
            "SELECT status FROM engagements WHERE engagement_id = ?",
            (record.engagement_id,),
        ).fetchone()
        if engagement is None:
            raise ValueError(f"Unknown engagement: {record.engagement_id}")
        if engagement["status"] != "active":
            raise ValueError("Cannot add CWE hypotheses to a non-active engagement.")
        finding = connection.execute(
            """
            SELECT 1 FROM engagement_findings
            WHERE engagement_id = ? AND finding_id = ?
            """,
            (record.engagement_id, record.finding_id),
        ).fetchone()
        if finding is None:
            raise ValueError("Finding not found in the selected engagement.")
        if len(set(record.contradictory_evidence_refs)) != len(record.contradictory_evidence_refs):
            raise ValueError("Contradictory CWE evidence references cannot contain duplicates.")
        if set(record.evidence_refs) & set(record.contradictory_evidence_refs):
            raise ValueError(
                "Supporting and contradictory CWE evidence references must be distinct."
            )
        if record.contradictory_evidence_refs:
            _validate_cwe_evidence_refs(
                connection, record.engagement_id, record.finding_id,
                record.contradictory_evidence_refs,
            )
        if record.status == "validated":
            _validate_cwe_evidence_refs(
                connection, record.engagement_id, record.finding_id,
                record.evidence_refs,
            )
        duplicate = connection.execute(
            """
            SELECT 1 FROM cwe_hypotheses
            WHERE engagement_id = ? AND finding_id = ? AND cwe_id = ?
            """,
            (record.engagement_id, record.finding_id, record.cwe_id),
        ).fetchone()
        if duplicate is not None:
            raise ValueError("This finding already has a hypothesis for the selected CWE.")
        connection.execute(
            """
            INSERT INTO cwe_hypotheses (
                hypothesis_id, engagement_id, finding_id, cwe_id, cwe_name,
                cwe_list_version, mapping_source, rationale, confidence, status,
                evidence_refs_json, contradictory_evidence_refs_json,
                missing_evidence_json, validation_guidance_json, component_context_json,
                domain, affected_assets_json, preconditions_json,
                alternative_explanations_json, created_by, created_at, updated_at
            ) VALUES (
                ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CAST(? AS JSONB), CAST(? AS JSONB),
                CAST(? AS JSONB), CAST(? AS JSONB), CAST(? AS JSONB), ?,
                CAST(? AS JSONB), CAST(? AS JSONB), CAST(? AS JSONB), ?, ?, ?
            )
            """,
            (
                record.hypothesis_id, record.engagement_id, record.finding_id,
                record.cwe_id, record.cwe_name, record.cwe_list_version,
                record.mapping_source, record.rationale, record.confidence,
                record.status, json.dumps(record.evidence_refs),
                json.dumps(record.contradictory_evidence_refs),
                json.dumps(record.missing_evidence), json.dumps(record.validation_guidance),
                json.dumps([item.model_dump(mode="json") for item in record.component_context]),
                record.domain, json.dumps(record.affected_assets), json.dumps(record.preconditions),
                json.dumps(record.alternative_explanations),
                record.created_by, now, now,
            ),
        )
        connection.execute(
            """
            INSERT INTO cwe_hypothesis_events (
                hypothesis_id, from_status, to_status, actor, note, created_at
            ) VALUES (?, NULL, ?, ?, ?, ?)
            """,
            (record.hypothesis_id, record.status, record.created_by,
             "CWE hypothesis created", now),
        )
    return record


def get_engagement_cwe_hypotheses(
    engagement_id: str, finding_id: str | None = None
) -> list[CweHypothesisRecord]:
    """List persistent CWE hypotheses, optionally narrowed to one finding."""
    with _connect() as connection:
        if finding_id is None:
            rows = connection.execute(
                """
                SELECT * FROM cwe_hypotheses
                WHERE engagement_id = ?
                ORDER BY updated_at DESC, cwe_id
                """,
                (engagement_id,),
            ).fetchall()
        else:
            rows = connection.execute(
                """
                SELECT * FROM cwe_hypotheses
                WHERE engagement_id = ? AND finding_id = ?
                ORDER BY cwe_id
                """,
                (engagement_id, finding_id),
            ).fetchall()
    return [
        CweHypothesisRecord(
            hypothesis_id=row["hypothesis_id"], engagement_id=row["engagement_id"],
            finding_id=row["finding_id"], cwe_id=row["cwe_id"], cwe_name=row["cwe_name"],
            cwe_list_version=row["cwe_list_version"], mapping_source=row["mapping_source"],
            rationale=row["rationale"], confidence=row["confidence"], status=row["status"],
            evidence_refs=_json_load(row["evidence_refs_json"]),
            contradictory_evidence_refs=_json_load(row["contradictory_evidence_refs_json"]),
            missing_evidence=_json_load(row["missing_evidence_json"]),
            validation_guidance=_json_load(row["validation_guidance_json"]),
            component_context=[
                CweComponentContext.model_validate(item)
                for item in _json_load(row["component_context_json"])
            ],
            domain=row["domain"],
            affected_assets=_json_load(row["affected_assets_json"]),
            preconditions=_json_load(row["preconditions_json"]),
            alternative_explanations=_json_load(row["alternative_explanations_json"]),
            created_by=row["created_by"], created_at=row["created_at"],
            updated_at=row["updated_at"],
        )
        for row in rows
    ]


def update_cwe_hypothesis(
    engagement_id: str,
    hypothesis_id: str,
    *,
    status: CweHypothesisStatus,
    confidence: Literal["low", "medium", "high"],
    rationale: str,
    evidence_refs: list[str],
    missing_evidence: list[str],
    validation_guidance: list[str],
    domain: Literal[
        "web_api", "network", "linux_windows", "identity_ad", "mobile", "wireless",
        "cloud", "containers", "database", "source_code", "iot_firmware",
        "network_appliance", "general",
    ] | None = None,
    affected_assets: list[str] | None = None,
    preconditions: list[str] | None = None,
    alternative_explanations: list[str] | None = None,
    contradictory_evidence_refs: list[str] | None = None,
    actor: str = "operator",
    note: str | None = None,
) -> CweHypothesisRecord:
    """Update a CWE hypothesis and append its immutable lifecycle event."""
    normalized_actor = actor.strip()
    normalized_note = note.strip() if note is not None else None
    if not normalized_actor or len(normalized_actor) > 256:
        raise ValueError("CWE hypothesis actor must contain 1 to 256 characters.")
    if not rationale.strip() or len(rationale) > 4000:
        raise ValueError("CWE mapping rationale must contain 1 to 4000 characters.")
    if any(
        len(values) > 100
        for values in (
            evidence_refs, missing_evidence, validation_guidance,
            *(values for values in (
                affected_assets, preconditions, alternative_explanations,
                contradictory_evidence_refs,
            ) if values is not None),
        )
    ):
        raise ValueError("CWE hypothesis lists cannot contain more than 100 entries.")
    allowed_domains = {
        "web_api", "network", "linux_windows", "identity_ad", "mobile", "wireless",
        "cloud", "containers", "database", "source_code", "iot_firmware",
        "network_appliance", "general",
    }
    if domain is not None and domain not in allowed_domains:
        raise ValueError("Unsupported CWE assessment domain.")
    if status == "validated" and contradictory_evidence_refs:
        raise ValueError(
            "A CWE hypothesis with unresolved contradictory evidence cannot be validated."
        )
    if status == "validated" and (confidence != "high" or not evidence_refs):
        raise ValueError(
            "A validated CWE hypothesis requires high confidence and at least one "
            "evidence reference."
        )
    now = datetime.now(UTC)
    with _connect() as connection:
        engagement = connection.execute(
            "SELECT status FROM engagements WHERE engagement_id = ?",
            (engagement_id,),
        ).fetchone()
        if engagement is None:
            raise ValueError(f"Unknown engagement: {engagement_id}")
        if engagement["status"] != "active":
            raise ValueError("Cannot update CWE hypotheses in a non-active engagement.")
        current = connection.execute(
            """
            SELECT * FROM cwe_hypotheses
            WHERE engagement_id = ? AND hypothesis_id = ?
            FOR UPDATE
            """,
            (engagement_id, hypothesis_id),
        ).fetchone()
        if current is None:
            raise ValueError("CWE hypothesis not found in the selected engagement.")
        if status == "validated":
            _validate_cwe_evidence_refs(
                connection, engagement_id, current["finding_id"], evidence_refs
            )
        previous = current["status"]
        previous_contradictory_refs = _json_load(current["contradictory_evidence_refs_json"])
        next_contradictory_refs = (
            contradictory_evidence_refs
            if contradictory_evidence_refs is not None
            else previous_contradictory_refs
        )
        if status == "validated" and next_contradictory_refs:
            raise ValueError(
                "A CWE hypothesis with unresolved contradictory evidence cannot be validated."
            )
        if len(set(next_contradictory_refs)) != len(next_contradictory_refs):
            raise ValueError("Contradictory CWE evidence references cannot contain duplicates.")
        if set(evidence_refs) & set(next_contradictory_refs):
            raise ValueError(
                "Supporting and contradictory CWE evidence references must be distinct."
            )
        if next_contradictory_refs:
            _validate_cwe_evidence_refs(
                connection, engagement_id, current["finding_id"], next_contradictory_refs
            )
        contradictory_refs_changed = next_contradictory_refs != previous_contradictory_refs
        if contradictory_refs_changed and not normalized_note:
            raise ValueError(
                "A non-empty audit note is required when contradictory evidence references change."
            )
        connection.execute(
            """
            UPDATE cwe_hypotheses SET status = ?, confidence = ?, rationale = ?,
                evidence_refs_json = ?, contradictory_evidence_refs_json = ?,
                missing_evidence_json = ?,
                validation_guidance_json = ?, domain = ?, affected_assets_json = ?,
                preconditions_json = ?, alternative_explanations_json = ?, updated_at = ?
            WHERE engagement_id = ? AND hypothesis_id = ?
            """,
            (
                status, confidence, rationale, json.dumps(evidence_refs),
                json.dumps(next_contradictory_refs),
                json.dumps(missing_evidence), json.dumps(validation_guidance),
                domain if domain is not None else current["domain"],
                json.dumps(
                    affected_assets if affected_assets is not None
                    else _json_load(current["affected_assets_json"])
                ),
                json.dumps(
                    preconditions if preconditions is not None
                    else _json_load(current["preconditions_json"])
                ),
                json.dumps(
                    alternative_explanations if alternative_explanations is not None
                    else _json_load(current["alternative_explanations_json"])
                ),
                now, engagement_id, hypothesis_id,
            ),
        )
        if previous != status:
            connection.execute(
                """
                INSERT INTO cwe_hypothesis_events (
                    hypothesis_id, from_status, to_status, actor, note, created_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (hypothesis_id, previous, status, normalized_actor, normalized_note, now),
            )
        if contradictory_refs_changed:
            connection.execute(
                """
                INSERT INTO cwe_hypothesis_events (
                    hypothesis_id, from_status, to_status, actor, note, created_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    hypothesis_id, status, status, normalized_actor,
                    normalized_note, now,
                ),
            )
    return next(
        item for item in get_engagement_cwe_hypotheses(engagement_id)
        if item.hypothesis_id == hypothesis_id
    )


def list_cwe_hypothesis_events(
    engagement_id: str, hypothesis_id: str
) -> list[CweHypothesisEventRecord]:
    """Return append-only status history for one CWE hypothesis."""
    with _connect() as connection:
        rows = connection.execute(
            """
            SELECT event_id, hypothesis_id, from_status, to_status, actor, note, created_at
            FROM cwe_hypothesis_events
            WHERE hypothesis_id = ? AND EXISTS (
                SELECT 1 FROM cwe_hypotheses
                WHERE hypothesis_id = ? AND engagement_id = ?
            )
            ORDER BY event_id
            """,
            (hypothesis_id, hypothesis_id, engagement_id),
        ).fetchall()
    return [
        CweHypothesisEventRecord(
            event_id=row["event_id"],
            hypothesis_id=row["hypothesis_id"],
            from_status=row["from_status"],
            to_status=row["to_status"],
            actor=row["actor"],
            note=row["note"],
            created_at=row["created_at"],
        )
        for row in rows
    ]


def sync_engagement_evidence_gaps(
    engagement_id: str,
    gaps: list[dict[str, object]],
    *,
    source_record_type: str,
    source_record_id: str,
    source_record_sha256: str,
    actor: str = "evidence_ingestion",
) -> None:
    """Upsert observed gap snapshots without overwriting analyst lifecycle decisions."""
    normalized_actor = actor.strip()
    if not normalized_actor or len(normalized_actor) > 256:
        raise ValueError("Evidence gap actor must contain 1 to 256 characters.")
    if source_record_type not in {
        "scan_report", "kubernetes_assessment_analysis", "core_operation_plan"
    }:
        raise ValueError("Unsupported evidence gap source record type.")
    if not source_record_id.strip() or len(source_record_id) > 128:
        raise ValueError("Evidence gap source record ID must contain 1 to 128 characters.")
    if (
        len(source_record_sha256) != 64
        or any(char not in "0123456789abcdef" for char in source_record_sha256)
    ):
        raise ValueError("Evidence gap source digest must be lowercase SHA-256.")
    now = datetime.now(UTC)
    with _connect() as connection:
        engagement = connection.execute(
            "SELECT status FROM engagements WHERE engagement_id = ? FOR UPDATE",
            (engagement_id,),
        ).fetchone()
        if engagement is None:
            raise ValueError("Evidence gaps require an existing engagement.")
        for gap in gaps:
            gap_id = str(gap.get("gap_id") or "")
            domain = str(gap.get("domain") or "")
            source_type = str(gap.get("source_type") or source_record_type)
            source_ref = str(gap.get("source_ref") or "")
            gap_type = str(gap.get("gap_type") or domain or "unspecified")
            status = str(gap.get("status") or "unresolved")
            gap_engagement_id = gap.get("engagement_id")
            if gap_engagement_id not in {None, engagement_id}:
                raise ValueError("Evidence gap engagement identity does not match its registry.")
            if status != "unresolved":
                raise ValueError(
                    "Source ingestion may create only unresolved evidence gaps; "
                    "analyst status is managed separately."
                )
            if (
                not gap_id or len(gap_id) > 64
                or not domain or len(domain) > 64
                or not source_type or len(source_type) > 64
                or not source_ref or len(source_ref) > 512
                or not gap_type or len(gap_type) > 128
            ):
                raise ValueError("Evidence gap identity fields are invalid.")
            if status not in {"unresolved", "in_progress", "resolved", "inconclusive"}:
                raise ValueError("Evidence gap status is invalid.")
            if gap.get("confirmation_status", "not_confirmed") != "not_confirmed":
                raise ValueError("Evidence gap ingestion cannot confirm vulnerabilities.")
            source_provenance = gap.get("provenance", {})
            if not isinstance(source_provenance, dict):
                raise ValueError("Evidence gap provenance must be a JSON object.")
            normalized_provenance = dict(source_provenance)
            for field in (
                "cluster_id", "path_kind", "actor", "target",
                "target_namespace", "evidence_refs",
            ):
                if field in gap:
                    normalized_provenance.setdefault(field, gap[field])
            required_evidence = gap.get(
                "required_evidence", gap.get("missing_evidence", [])
            )
            if not isinstance(required_evidence, list):
                raise ValueError("Evidence gap required evidence must be a list.")
            payloads = {
                "subject_refs_json": gap.get("subject_refs", []),
                "required_evidence_json": required_evidence,
                "conditions_json": gap.get("conditions", []),
                "provenance_json": normalized_provenance,
            }
            encoded = {
                key: json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
                for key, value in payloads.items()
            }
            existing = connection.execute(
                "SELECT status, latest_source_record_type, latest_source_record_id, "
                "latest_source_record_sha256 FROM engagement_evidence_gaps "
                "WHERE engagement_id = ? AND gap_id = ? FOR UPDATE",
                (engagement_id, gap_id),
            ).fetchone()
            if (
                existing is not None
                and existing["latest_source_record_type"] == source_record_type
                and existing["latest_source_record_id"] == source_record_id
                and existing["latest_source_record_sha256"] == source_record_sha256
            ):
                continue
            if existing is None:
                connection.execute(
                    """
                    INSERT INTO engagement_evidence_gaps (
                        engagement_id, gap_id, domain, source_type, source_ref, gap_type,
                        subject_refs_json, status, required_evidence_json, conditions_json,
                        provenance_json, confirmation_status, latest_source_record_type,
                        latest_source_record_id, latest_source_record_sha256, first_seen_at,
                        last_seen_at, occurrence_count, created_by, updated_by, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, CAST(? AS JSONB), ?, CAST(? AS JSONB),
                              CAST(? AS JSONB), CAST(? AS JSONB), 'not_confirmed', ?, ?, ?,
                              ?, ?, 1, ?, ?, ?)
                    """,
                    (
                        engagement_id, gap_id, domain, source_type, source_ref, gap_type,
                        encoded["subject_refs_json"], status,
                        encoded["required_evidence_json"], encoded["conditions_json"],
                        encoded["provenance_json"], source_record_type, source_record_id,
                        source_record_sha256, now, now, normalized_actor, normalized_actor, now,
                    ),
                )
                event_type = "observed"
                from_status = None
                to_status = status
                note = "Evidence gap first observed from an immutable source record."
            else:
                previous_status = str(existing["status"])
                next_status = (
                    "unresolved"
                    if previous_status in {"resolved", "inconclusive"}
                    else previous_status
                )
                connection.execute(
                    """
                    UPDATE engagement_evidence_gaps
                    SET domain = ?, source_type = ?, source_ref = ?, gap_type = ?,
                        subject_refs_json = CAST(? AS JSONB), status = ?,
                        required_evidence_json = CAST(? AS JSONB),
                        conditions_json = CAST(? AS JSONB),
                        provenance_json = CAST(? AS JSONB),
                        latest_source_record_type = ?, latest_source_record_id = ?,
                        latest_source_record_sha256 = ?, last_seen_at = ?,
                        occurrence_count = occurrence_count + 1,
                        updated_by = ?, updated_at = ?
                    WHERE engagement_id = ? AND gap_id = ?
                    """,
                    (
                        domain, source_type, source_ref, gap_type,
                        encoded["subject_refs_json"], next_status,
                        encoded["required_evidence_json"], encoded["conditions_json"],
                        encoded["provenance_json"], source_record_type, source_record_id,
                        source_record_sha256, now, normalized_actor, now, engagement_id, gap_id,
                    ),
                )
                if next_status != previous_status:
                    event_type = "reopened"
                    from_status = previous_status
                    to_status = next_status
                    note = "A later source snapshot re-observed a previously closed gap."
                else:
                    event_type = "observed"
                    from_status = previous_status
                    to_status = previous_status
                    note = "Evidence gap re-observed from a later immutable source record."
            connection.execute(
                """
                INSERT INTO evidence_gap_events (
                    event_id, engagement_id, gap_id, event_type, from_status, to_status,
                    actor, note, source_record_type, source_record_id,
                    source_record_sha256, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(uuid4()), engagement_id, gap_id, event_type, from_status, to_status,
                    normalized_actor, note, source_record_type, source_record_id,
                    source_record_sha256, now,
                ),
            )


def list_engagement_evidence_gaps(
    engagement_id: str, *, status: str | None = None, limit: int = 500
) -> list[dict[str, object]]:
    """List persistent evidence gap state for one engagement."""
    bounded_limit = max(1, min(limit, 2000))
    if status is not None and status not in {
        "unresolved", "in_progress", "resolved", "inconclusive"
    }:
        raise ValueError("Unsupported evidence gap status filter.")
    with _connect() as connection:
        if status is None:
            rows = connection.execute(
                """
                SELECT * FROM engagement_evidence_gaps
                WHERE engagement_id = ?
                ORDER BY last_seen_at DESC, gap_id LIMIT ?
                """,
                (engagement_id, bounded_limit),
            ).fetchall()
        else:
            rows = connection.execute(
                """
                SELECT * FROM engagement_evidence_gaps
                WHERE engagement_id = ? AND status = ?
                ORDER BY last_seen_at DESC, gap_id LIMIT ?
                """,
                (engagement_id, status, bounded_limit),
            ).fetchall()
    return [
        {
            "engagement_id": row["engagement_id"],
            "gap_id": row["gap_id"],
            "domain": row["domain"],
            "source_type": row["source_type"],
            "source_ref": row["source_ref"],
            "gap_type": row["gap_type"],
            "subject_refs": _json_load(row["subject_refs_json"]),
            "status": row["status"],
            "required_evidence": _json_load(row["required_evidence_json"]),
            "conditions": _json_load(row["conditions_json"]),
            "provenance": _json_load(row["provenance_json"]),
            "confirmation_status": row["confirmation_status"],
            "latest_source_record_type": row["latest_source_record_type"],
            "latest_source_record_id": row["latest_source_record_id"],
            "latest_source_record_sha256": row["latest_source_record_sha256"],
            "first_seen_at": row["first_seen_at"],
            "last_seen_at": row["last_seen_at"],
            "occurrence_count": row["occurrence_count"],
            "updated_by": row["updated_by"],
            "updated_at": row["updated_at"],
        }
        for row in rows
    ]


def get_engagement_evidence_gap(
    engagement_id: str, gap_id: str
) -> dict[str, object] | None:
    """Retrieve one persistent evidence gap in its engagement boundary."""
    return next(
        (
            item for item in list_engagement_evidence_gaps(engagement_id, limit=2000)
            if item["gap_id"] == gap_id
        ),
        None,
    )


def update_engagement_evidence_gap_status(
    engagement_id: str,
    gap_id: str,
    *,
    status: str,
    actor: str,
    note: str,
) -> dict[str, object]:
    """Append an analyst status event; resolution waits for persisted evidence review."""
    normalized_actor = actor.strip()
    normalized_note = note.strip()
    if not normalized_actor or len(normalized_actor) > 256:
        raise ValueError("Evidence gap actor must contain 1 to 256 characters.")
    if not normalized_note or len(normalized_note) > 2000:
        raise ValueError("Evidence gap status changes require a note of 1 to 2000 characters.")
    if status not in {"unresolved", "in_progress", "inconclusive"}:
        raise ValueError(
            "Evidence gaps cannot be marked resolved until independent evidence "
            "attachments and review are implemented."
        )
    now = datetime.now(UTC)
    with _connect() as connection:
        row = connection.execute(
            "SELECT status FROM engagement_evidence_gaps "
            "WHERE engagement_id = ? AND gap_id = ? FOR UPDATE",
            (engagement_id, gap_id),
        ).fetchone()
        if row is None:
            raise ValueError("Evidence gap not found.")
        previous = str(row["status"])
        allowed = {
            "unresolved": {"unresolved", "in_progress", "inconclusive"},
            "in_progress": {"unresolved", "in_progress", "inconclusive"},
            "resolved": {"unresolved", "in_progress", "inconclusive"},
            "inconclusive": {"unresolved", "in_progress", "inconclusive"},
        }
        if status not in allowed[previous]:
            raise ValueError("Invalid evidence gap status transition.")
        connection.execute(
            """
            UPDATE engagement_evidence_gaps
            SET status = ?, updated_by = ?, updated_at = ?
            WHERE engagement_id = ? AND gap_id = ?
            """,
            (status, normalized_actor, now, engagement_id, gap_id),
        )
        connection.execute(
            """
            INSERT INTO evidence_gap_events (
                event_id, engagement_id, gap_id, event_type, from_status, to_status,
                actor, note, source_record_type, source_record_id,
                source_record_sha256, created_at
            ) VALUES (?, ?, ?, 'status_changed', ?, ?, ?, ?, NULL, NULL, NULL, ?)
            """,
            (
                str(uuid4()), engagement_id, gap_id, previous, status,
                normalized_actor, normalized_note, now,
            ),
        )
    result = get_engagement_evidence_gap(engagement_id, gap_id)
    if result is None:
        raise RuntimeError("Evidence gap disappeared after status update.")
    return result


def attach_task_artifact_to_evidence_gap(
    engagement_id: str,
    gap_id: str,
    *,
    task_id: str,
    artifact_id: str,
    actor: str,
    note: str,
) -> dict[str, object]:
    """Attach one verified task artifact once to an engagement evidence gap."""
    normalized_actor = actor.strip()
    normalized_note = note.strip()
    if not normalized_actor or len(normalized_actor) > 256:
        raise ValueError("Evidence attachment actor must contain 1 to 256 characters.")
    if not normalized_note or len(normalized_note) > 2000:
        raise ValueError("Evidence attachment requires a note of 1 to 2000 characters.")
    now = datetime.now(UTC)
    with _connect() as connection:
        gap = connection.execute(
            "SELECT status FROM engagement_evidence_gaps "
            "WHERE engagement_id = ? AND gap_id = ? FOR UPDATE",
            (engagement_id, gap_id),
        ).fetchone()
        if gap is None:
            raise ValueError("Evidence gap not found.")
        artifact = connection.execute(
            """
            SELECT artifact.artifact_id, artifact.task_id, artifact.engagement_id,
                   artifact.name, artifact.media_type, artifact.content,
                   artifact.sha256, artifact.size_bytes
            FROM task_artifacts AS artifact
            JOIN tasks ON tasks.task_id = artifact.task_id
                AND tasks.engagement_id = artifact.engagement_id
            WHERE artifact.task_id = ? AND artifact.artifact_id = ?
                AND artifact.engagement_id = ? AND tasks.engagement_id = ?
            """,
            (task_id, artifact_id, engagement_id, engagement_id),
        ).fetchone()
        if artifact is None:
            raise ValueError("Evidence artifact must belong to a task in the same engagement.")
        content = artifact["content"]
        if (
            not isinstance(content, (bytes, bytearray, memoryview))
            or len(content) != artifact["size_bytes"]
            or hashlib.sha256(bytes(content)).hexdigest() != artifact["sha256"]
        ):
            raise ValueError("Evidence artifact failed its SHA-256 integrity check.")

        source_record_id = f"{task_id}:{artifact_id}"
        existing = connection.execute(
            """
            SELECT event_id, actor, note, source_record_sha256, created_at
            FROM evidence_gap_events
            WHERE engagement_id = ? AND gap_id = ?
                AND event_type = 'evidence_attached'
                AND source_record_type = 'task_artifact'
                AND source_record_id = ?
            ORDER BY created_at, event_id LIMIT 1
            """,
            (engagement_id, gap_id, source_record_id),
        ).fetchone()
        already_attached = existing is not None
        if existing is None:
            event_id = str(uuid4())
            event_actor = normalized_actor
            event_note = normalized_note
            event_sha256 = str(artifact["sha256"])
            created_at = now
            connection.execute(
                """
                INSERT INTO evidence_gap_events (
                    event_id, engagement_id, gap_id, event_type, from_status, to_status,
                    actor, note, source_record_type, source_record_id,
                    source_record_sha256, created_at
                ) VALUES (?, ?, ?, 'evidence_attached', ?, ?, ?, ?, 'task_artifact', ?, ?, ?)
                """,
                (
                    event_id, engagement_id, gap_id, gap["status"], gap["status"],
                    event_actor, event_note, source_record_id, event_sha256, created_at,
                ),
            )
        else:
            event_id = str(existing["event_id"])
            event_actor = str(existing["actor"])
            event_note = str(existing["note"])
            event_sha256 = str(existing["source_record_sha256"])
            created_at = existing["created_at"]
    return {
        "event_id": event_id,
        "event_type": "evidence_attached",
        "engagement_id": engagement_id,
        "gap_id": gap_id,
        "task_id": task_id,
        "artifact_id": artifact_id,
        "name": artifact["name"],
        "media_type": artifact["media_type"],
        "sha256": event_sha256,
        "size_bytes": artifact["size_bytes"],
        "actor": event_actor,
        "note": event_note,
        "created_at": created_at,
        "already_attached": already_attached,
        "confirmation_status": "not_confirmed",
    }

def list_engagement_evidence_gap_events(
    engagement_id: str, gap_id: str, *, limit: int = 500
) -> list[dict[str, object]]:
    """Return append-only event history for one engagement evidence gap."""
    bounded_limit = max(1, min(limit, 2000))
    with _connect() as connection:
        rows = connection.execute(
            """
            SELECT event_id, event_type, from_status, to_status, actor, note,
                   source_record_type, source_record_id, source_record_sha256, created_at
            FROM evidence_gap_events
            WHERE engagement_id = ? AND gap_id = ?
            ORDER BY created_at, event_id LIMIT ?
            """,
            (engagement_id, gap_id, bounded_limit),
        ).fetchall()
    return [dict(row) for row in rows]


def get_engagement_sbom_document(
    engagement_id: str, report_id: int
) -> dict[str, object] | None:
    """Load an SBOM artifact only through a report owned by this engagement."""
    with _connect() as connection:
        row = connection.execute(
            """
            SELECT artifact.sha256, artifact.media_type, artifact.content,
                   artifact.size_bytes, link.source_name, link.document_json,
                   link.normalized_report_sha256, link.document_sha256,
                   report.id AS report_id, report.engagement_id,
                   report.report_json, report.report_json::text AS report_json_text,
                   link.document_json::text AS document_json_text
            FROM reports AS report
            JOIN sbom_report_artifacts AS link ON link.report_id = report.id
            JOIN sbom_artifacts AS artifact ON artifact.sha256 = link.sha256
            WHERE report.engagement_id = ? AND report.id = ?
            """,
            (engagement_id, report_id),
        ).fetchone()
    if row is None:
        return None
    content = row["content"]
    report_payload = _json_load(row["report_json"])
    document_payload = _json_load(row["document_json"])
    if (
        not isinstance(content, (bytes, bytearray, memoryview))
        or len(content) != row["size_bytes"]
        or hashlib.sha256(bytes(content)).hexdigest() != row["sha256"]
    ):
        raise RuntimeError("Stored engagement SBOM failed its source SHA-256 integrity check.")
    if (
        not isinstance(report_payload, dict)
        or not isinstance(document_payload, dict)
        or not isinstance(row["normalized_report_sha256"], str)
        or _json_text_sha256(row["report_json_text"]) != row["normalized_report_sha256"]
        or not isinstance(row["document_sha256"], str)
        or _json_text_sha256(row["document_json_text"]) != row["document_sha256"]
    ):
        raise RuntimeError("Stored engagement SBOM normalized metadata integrity check failed.")
    return {
        "report_id": row["report_id"],
        "engagement_id": row["engagement_id"],
        "sha256": row["sha256"],
        "media_type": row["media_type"],
        "content": bytes(content),
        "size_bytes": row["size_bytes"],
        "source_name": row["source_name"],
        "document": document_payload,
        "components": report_payload.get("components", []),
    }



def get_engagement_report_source(
    engagement_id: str, report_id: int
) -> dict[str, object] | None:
    """Load report source bytes with engagement and Task-artifact provenance."""
    with _connect() as connection:
        row = connection.execute(
            """
            SELECT report.id AS report_id, report.engagement_id, report.report_json,
                   report.report_json::text AS report_json_text,
                   artifact.sha256, artifact.normalized_report_sha256,
                   artifact.media_type, artifact.source_name,
                   artifact.content, artifact.size_bytes,
                   NULL::VARCHAR(36) AS source_task_id,
                   NULL::INTEGER AS source_attempt
            FROM reports AS report
            JOIN report_source_artifacts AS artifact ON artifact.report_id = report.id
            WHERE report.engagement_id = ? AND report.id = ?
            """,
            (engagement_id, report_id),
        ).fetchone()
        source_kind = "report_source_artifact"
        if row is None:
            # Older Worker reports kept the exact scanner bytes as Task Artifacts
            # but did not duplicate them in report_source_artifacts.
            row = connection.execute(
                """
                SELECT report.id AS report_id, report.engagement_id,
                       report.report_json,
                       report.report_json::text AS report_json_text,
                       artifact.sha256, artifact.media_type,
                       artifact.name AS source_name, artifact.content,
                       artifact.size_bytes, artifact.task_id AS source_task_id,
                       artifact.attempt AS source_attempt
                FROM reports AS report
                JOIN tasks AS source_task
                  ON source_task.task_id = report.report_json ->> 'origin_task_id'
                 AND source_task.engagement_id = report.engagement_id
                 AND source_task.status = 'succeeded'
                 AND source_task.attempt = CASE
                       WHEN jsonb_typeof(report.report_json -> 'origin_task_attempt') = 'number'
                       THEN (report.report_json ->> 'origin_task_attempt')::INTEGER
                       ELSE NULL
                     END
                JOIN task_artifacts AS artifact
                  ON artifact.task_id = source_task.task_id
                 AND artifact.engagement_id = report.engagement_id
                 AND artifact.attempt = CASE
                       WHEN jsonb_typeof(report.report_json -> 'origin_task_attempt') = 'number'
                       THEN (report.report_json ->> 'origin_task_attempt')::INTEGER
                       ELSE NULL
                     END
                 AND artifact.sha256 = report.report_json ->> 'source_sha256'
                WHERE report.engagement_id = ? AND report.id = ?
                ORDER BY artifact.created_at, artifact.artifact_id
                LIMIT 1
                """,
                (engagement_id, report_id),
            ).fetchone()
            source_kind = "task_artifact"
    if row is None:
        return None
    content = row["content"]
    report_payload = _json_load(row["report_json"])
    if (
        not isinstance(content, (bytes, bytearray, memoryview))
        or len(content) != row["size_bytes"]
        or hashlib.sha256(bytes(content)).hexdigest() != row["sha256"]
    ):
        raise RuntimeError(
            "Stored engagement report failed its source SHA-256 integrity check."
        )
    if not isinstance(report_payload, dict):
        raise RuntimeError("Stored engagement report metadata is malformed.")
    if source_kind == "report_source_artifact":
        if (
            not isinstance(row["normalized_report_sha256"], str)
            or _json_text_sha256(row["report_json_text"])
            != row["normalized_report_sha256"]
        ):
            raise RuntimeError(
                "Stored engagement report normalized metadata integrity check failed."
            )
    elif (
        report_payload.get("origin_task_id") != str(row["source_task_id"])
        or report_payload.get("origin_task_attempt") != row["source_attempt"]
        or report_payload.get("source_sha256") != row["sha256"]
    ):
        raise RuntimeError(
            "Worker report Task Artifact lineage or source digest does not match."
        )
    return {
        "report_id": row["report_id"],
        "engagement_id": row["engagement_id"],
        "sha256": row["sha256"],
        "media_type": row["media_type"],
        "source_name": row["source_name"],
        "content": bytes(content),
        "size_bytes": row["size_bytes"],
        "source_kind": source_kind,
        "source_task_id": row["source_task_id"],
        "source_attempt": row["source_attempt"],
        "report": report_payload,
    }


def get_engagement_network_report(
    engagement_id: str, report_id: int
) -> dict[str, object] | None:
    """Backward-compatible alias for the generic non-SBOM report-source loader."""
    return get_engagement_report_source(engagement_id, report_id)


def get_sbom_document(report_id: int) -> dict[str, object] | None:
    """Retrieve original SBOM bytes and verify their content-addressed integrity."""
    with _connect() as connection:
        row = connection.execute(
            """
            SELECT artifact.sha256, artifact.media_type, artifact.content,
                   artifact.size_bytes, link.source_name, link.document_json
            FROM sbom_report_artifacts AS link
            JOIN sbom_artifacts AS artifact ON artifact.sha256 = link.sha256
            WHERE link.report_id = ?
            """,
            (report_id,),
        ).fetchone()
    if row is None:
        return None
    content = row["content"]
    if (
        not isinstance(content, (bytes, bytearray, memoryview))
        or len(content) != row["size_bytes"]
        or hashlib.sha256(bytes(content)).hexdigest() != row["sha256"]
    ):
        raise RuntimeError("Stored SBOM artifact failed its SHA-256 integrity check.")
    return {
        "sha256": row["sha256"],
        "media_type": row["media_type"],
        "content": bytes(content),
        "size_bytes": row["size_bytes"],
        "source_name": row["source_name"],
        "document": _json_load(row["document_json"]),
    }


def save_kubernetes_assessment_analysis(
    engagement_id: str,
    *,
    cluster_id: str,
    previous_source_sha256: str,
    current_source_sha256: str,
    audit_source_sha256: str,
    previous_source_size_bytes: int,
    current_source_size_bytes: int,
    audit_source_size_bytes: int,
    previous_captured_at: datetime,
    current_captured_at: datetime,
    analyzer_version: str,
    analysis: dict[str, object],
    created_by: str = "operator",
) -> dict[str, object]:
    """Append one immutable, provenance-backed Kubernetes assessment result."""
    actor = created_by.strip()
    if not actor or len(actor) > 256:
        raise ValueError("Kubernetes analysis actor must contain 1 to 256 characters.")
    if not cluster_id.strip() or len(cluster_id) > 256:
        raise ValueError("Kubernetes analysis cluster ID must contain 1 to 256 characters.")
    for digest in (previous_source_sha256, current_source_sha256, audit_source_sha256):
        if len(digest) != 64 or any(char not in "0123456789abcdef" for char in digest):
            raise ValueError("Kubernetes analysis source hashes must be lowercase SHA-256.")
    if min(
        previous_source_size_bytes, current_source_size_bytes, audit_source_size_bytes
    ) <= 0:
        raise ValueError("Kubernetes analysis source sizes must be positive.")
    if (
        previous_captured_at.tzinfo is None or previous_captured_at.utcoffset() is None
        or current_captured_at.tzinfo is None or current_captured_at.utcoffset() is None
        or current_captured_at <= previous_captured_at
    ):
        raise ValueError(
            "Kubernetes analysis requires an increasing timezone-aware capture window."
        )
    if not analyzer_version.strip() or len(analyzer_version) > 32:
        raise ValueError("Kubernetes analyzer version must contain 1 to 32 characters.")
    if analysis.get("analysis_type") != "kubernetes_inventory_rbac_temporal":
        raise ValueError("Unsupported Kubernetes assessment analysis type.")
    if analysis.get("cluster_id") != cluster_id:
        raise ValueError("Kubernetes analysis cluster identity does not match provenance.")
    if analysis.get("findings_created") is not False or analysis.get(
        "attack_graph_edges_created"
    ) is not False:
        raise ValueError("Kubernetes analysis persistence cannot accept promoted hypotheses.")

    analysis_payload = json.dumps(
        analysis, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    analysis_sha256 = hashlib.sha256(analysis_payload.encode("utf-8")).hexdigest()
    analysis_id = str(uuid4())
    created_at = datetime.now(UTC)
    with _connect() as connection:
        engagement = connection.execute(
            "SELECT status FROM engagements WHERE engagement_id = ? FOR UPDATE",
            (engagement_id,),
        ).fetchone()
        if engagement is None or engagement["status"] != "active":
            raise ValueError("Kubernetes assessment history requires an active engagement.")
        connection.execute(
            """
            INSERT INTO kubernetes_assessment_analyses (
                analysis_id, engagement_id, cluster_id,
                previous_source_sha256, current_source_sha256, audit_source_sha256,
                analysis_sha256, previous_source_size_bytes, current_source_size_bytes,
                audit_source_size_bytes,
                previous_captured_at, current_captured_at, analyzer_version,
                analysis_json, created_by, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                analysis_id, engagement_id, cluster_id,
                previous_source_sha256, current_source_sha256, audit_source_sha256,
                analysis_sha256, previous_source_size_bytes, current_source_size_bytes,
                audit_source_size_bytes, previous_captured_at, current_captured_at,
                analyzer_version, analysis_payload, actor, created_at,
            ),
        )
    return {
        "analysis_id": analysis_id,
        "engagement_id": engagement_id,
        "cluster_id": cluster_id,
        "previous_source_sha256": previous_source_sha256,
        "current_source_sha256": current_source_sha256,
        "audit_source_sha256": audit_source_sha256,
        "analysis_sha256": analysis_sha256,
        "previous_source_size_bytes": previous_source_size_bytes,
        "current_source_size_bytes": current_source_size_bytes,
        "audit_source_size_bytes": audit_source_size_bytes,
        "previous_captured_at": previous_captured_at,
        "current_captured_at": current_captured_at,
        "analyzer_version": analyzer_version,
        "created_by": actor,
        "created_at": created_at,
        "analysis": analysis,
    }


def _kubernetes_analysis_record(row: Any, *, include_analysis: bool) -> dict[str, object]:
    record: dict[str, object] = {
        "analysis_id": row["analysis_id"],
        "engagement_id": row["engagement_id"],
        "cluster_id": row["cluster_id"],
        "previous_source_sha256": row["previous_source_sha256"],
        "current_source_sha256": row["current_source_sha256"],
        "audit_source_sha256": row["audit_source_sha256"],
        "analysis_sha256": row["analysis_sha256"],
        "previous_source_size_bytes": row["previous_source_size_bytes"],
        "current_source_size_bytes": row["current_source_size_bytes"],
        "audit_source_size_bytes": row["audit_source_size_bytes"],
        "previous_captured_at": row["previous_captured_at"],
        "current_captured_at": row["current_captured_at"],
        "analyzer_version": row["analyzer_version"],
        "created_by": row["created_by"],
        "created_at": row["created_at"],
    }
    if include_analysis:
        analysis = _json_load(row["analysis_json"])
        payload = json.dumps(
            analysis, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        if hashlib.sha256(payload).hexdigest() != row["analysis_sha256"]:
            raise RuntimeError("Stored Kubernetes assessment result failed SHA-256 integrity.")
        record["analysis"] = analysis
    return record


def list_kubernetes_assessment_analyses(
    engagement_id: str, *, cluster_id: str | None = None, limit: int = 100
) -> list[dict[str, object]]:
    """List immutable Kubernetes analysis metadata in one engagement."""
    bounded_limit = max(1, min(limit, 500))
    with _connect() as connection:
        if cluster_id is None:
            rows = connection.execute(
                """
                SELECT * FROM kubernetes_assessment_analyses
                WHERE engagement_id = ?
                ORDER BY created_at DESC, analysis_id DESC LIMIT ?
                """,
                (engagement_id, bounded_limit),
            ).fetchall()
        else:
            rows = connection.execute(
                """
                SELECT * FROM kubernetes_assessment_analyses
                WHERE engagement_id = ? AND cluster_id = ?
                ORDER BY created_at DESC, analysis_id DESC LIMIT ?
                """,
                (engagement_id, cluster_id, bounded_limit),
            ).fetchall()
    return [_kubernetes_analysis_record(row, include_analysis=False) for row in rows]


def save_core_operation_plan(
    engagement_id: str,
    *,
    request: dict[str, object],
    plan: dict[str, object],
    created_by: str = "operator",
) -> dict[str, object]:
    """Append one immutable Core operation planning snapshot."""
    actor = created_by.strip()
    if not actor or len(actor) > 256:
        raise ValueError("Core plan actor must contain 1 to 256 characters.")
    if plan.get("engagement_id") != engagement_id:
        raise ValueError("Core plan engagement identity does not match its request.")
    operation_id = str(plan.get("selected_operation") or "").strip()
    entry_point = str(plan.get("entry_point") or "").strip()
    if not operation_id or len(operation_id) > 128:
        raise ValueError("Core plan requires a valid selected operation.")
    if not entry_point or len(entry_point) > 128:
        raise ValueError("Core plan requires a valid entry point.")
    request_payload = json.dumps(
        request, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    plan_payload = json.dumps(
        plan, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    if len(request_payload.encode("utf-8")) > 256_000:
        raise ValueError("Core plan request exceeds the 256 KB persistence limit.")
    if len(plan_payload.encode("utf-8")) > 1_000_000:
        raise ValueError("Core plan result exceeds the 1 MB persistence limit.")
    digest = hashlib.sha256(plan_payload.encode("utf-8")).hexdigest()
    missing_prerequisites = plan.get("missing_prerequisites", [])
    if not isinstance(missing_prerequisites, list):
        raise ValueError("Core operation plan missing prerequisites must be a list.")
    for prerequisite in missing_prerequisites:
        if (
            isinstance(prerequisite, dict)
            and prerequisite.get("kind") == "evidence"
            and not str(prerequisite.get("key") or "").strip()
        ):
            raise ValueError("Core operation evidence prerequisites require a key.")
    plan_id = str(uuid4())
    now = datetime.now(UTC)
    with _connect() as connection:
        engagement = connection.execute(
            "SELECT status FROM engagements WHERE engagement_id = ? FOR UPDATE",
            (engagement_id,),
        ).fetchone()
        if engagement is None or engagement["status"] != "active":
            raise ValueError("Core operation planning requires an active engagement.")
        connection.execute(
            """
            INSERT INTO core_operation_plans (
                plan_id, engagement_id, operation_id, entry_point,
                request_json, plan_json, plan_sha256, created_by, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                plan_id, engagement_id, operation_id, entry_point,
                request_payload, plan_payload, digest, actor, now.isoformat(),
            ),
        )
    evidence_gaps: list[dict[str, object]] = []
    domain = operation_id.split(".", 1)[0][:64] or "general"
    for prerequisite in missing_prerequisites:
        if not isinstance(prerequisite, dict) or prerequisite.get("kind") != "evidence":
            continue
        key = str(prerequisite["key"]).strip()
        identity = hashlib.sha256(
            f"{engagement_id}\\0{operation_id}\\0{key}".encode()
        ).hexdigest()[:32]
        description = str(prerequisite.get("description") or key)
        evidence_gaps.append({
            "gap_id": f"opgap-{identity}",
            "domain": domain,
            "source_type": "core_operation_plan",
            "source_ref": f"core-plan:{plan_id}",
            "gap_type": "operation_prerequisite",
            "status": "unresolved",
            "required_evidence": [key],
            "conditions": [{
                "type": "missing_operation_prerequisite",
                "description": description,
            }],
            "provenance": {
                "plan_id": plan_id,
                "operation_id": operation_id,
                "entry_point": entry_point,
                "plan_sha256": digest,
                "prerequisite_key": key,
                "automatic_resolution": False,
            },
            "confirmation_status": "not_confirmed",
        })
    if evidence_gaps:
        sync_engagement_evidence_gaps(
            engagement_id,
            evidence_gaps,
            source_record_type="core_operation_plan",
            source_record_id=plan_id,
            source_record_sha256=digest,
            actor=actor,
        )
    return {
        "plan_id": plan_id,
        "engagement_id": engagement_id,
        "operation_id": operation_id,
        "entry_point": entry_point,
        "request": request,
        "plan": plan,
        "plan_sha256": digest,
        "created_by": actor,
        "created_at": now.isoformat(),
    }


def _core_operation_plan_record(row: Any) -> dict[str, object]:
    plan = _json_load(row["plan_json"])
    payload = json.dumps(
        plan, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    if hashlib.sha256(payload).hexdigest() != row["plan_sha256"]:
        raise RuntimeError("Stored Core operation plan failed SHA-256 integrity.")
    return {
        "plan_id": row["plan_id"],
        "engagement_id": row["engagement_id"],
        "operation_id": row["operation_id"],
        "entry_point": row["entry_point"],
        "request": _json_load(row["request_json"]),
        "plan": plan,
        "plan_sha256": row["plan_sha256"],
        "created_by": row["created_by"],
        "created_at": (
            row["created_at"].isoformat()
            if isinstance(row["created_at"], datetime)
            else row["created_at"]
        ),
    }


def get_core_operation_plan(
    engagement_id: str, plan_id: str
) -> dict[str, object] | None:
    """Load one immutable planning snapshot scoped to its engagement."""
    with _connect() as connection:
        row = connection.execute(
            """
            SELECT * FROM core_operation_plans
            WHERE engagement_id = ? AND plan_id = ?
            """,
            (engagement_id, plan_id),
        ).fetchone()
    return _core_operation_plan_record(row) if row is not None else None


def list_core_operation_plans(
    engagement_id: str, *, operation_id: str | None = None, limit: int = 100
) -> list[dict[str, object]]:
    """List bounded immutable planning history within one engagement."""
    bounded_limit = max(1, min(limit, 500))
    with _connect() as connection:
        if operation_id is None:
            rows = connection.execute(
                """
                SELECT * FROM core_operation_plans
                WHERE engagement_id = ?
                ORDER BY created_at DESC, plan_id DESC LIMIT ?
                """,
                (engagement_id, bounded_limit),
            ).fetchall()
        else:
            rows = connection.execute(
                """
                SELECT * FROM core_operation_plans
                WHERE engagement_id = ? AND operation_id = ?
                ORDER BY created_at DESC, plan_id DESC LIMIT ?
                """,
                (engagement_id, operation_id, bounded_limit),
            ).fetchall()
    return [_core_operation_plan_record(row) for row in rows]


def create_task_from_core_operation_plan(
    engagement_id: str,
    plan_id: str,
    *,
    created_by: str,
    third_party: bool | None,
    approval_required: bool = False,
) -> TaskRecord:
    """Create a supported Worker Task from an immutable, ready Core plan.

    Only explicitly mapped Subfinder, dnsx, HTTPX, bounded Nuclei, and Nmap operations are accepted.
    Scope is evaluated by create_task at queue time and again by each Worker.
    """
    plan_record = get_core_operation_plan(engagement_id, plan_id)
    if plan_record is None:
        raise ValueError("Core operation plan was not found in this engagement.")
    plan = plan_record["plan"]
    if plan.get("status") != "ready_for_analysis":
        raise ValueError(
            "Core operation plan is not ready; resolve its prerequisites "
            "before Task handoff."
        )
    operation_id = plan_record["operation_id"]
    request = plan_record["request"]
    operator_inputs = (
        request.get("operator_inputs") if isinstance(request, dict) else None
    )
    if not isinstance(operator_inputs, dict):
        raise ValueError("Saved Core plan has no operator input mapping.")

    if operation_id == "network.subdomain_enumeration":
        target = operator_inputs.get("domain")
        if not isinstance(target, str) or not target.strip():
            raise ValueError("Saved Core plan has no explicit root DNS domain.")
        from vre.tools.subfinder import SubfinderAdapter

        try:
            normalized_target = SubfinderAdapter.normalize_target(target.strip())
        except ValueError as exc:
            raise ValueError(
                f"Core plan domain is not supported by Subfinder: {exc}"
            ) from exc
        action = ScopeAction.PASSIVE_COLLECTION
        expected_action = action.value
        task_type = "subdomain_enumeration"
        tool_id = "subfinder"
        task_input = {}
    elif operation_id == "web.endpoint_inventory":
        target = operator_inputs.get("base_url")
        if not isinstance(target, str) or not target.strip():
            raise ValueError("Saved Core plan has no explicit application base URL.")
        from vre.tools.httpx import HttpxAdapter

        try:
            normalized_target, _port, _protocol = HttpxAdapter.normalize_target(
                target.strip()
            )
        except ValueError as exc:
            raise ValueError(
                f"Core plan base URL is not an HTTPX origin: {exc}"
            ) from exc
        action = ScopeAction.LOW_IMPACT_DISCOVERY
        expected_action = action.value
        task_type = "web_endpoint_inventory"
        tool_id = "httpx"
        task_input = {}
    elif operation_id == "network.dns_resolution":
        target = operator_inputs.get("domain")
        if not isinstance(target, str) or not target.strip():
            raise ValueError("Saved Core plan has no explicit DNS domain.")
        from vre.tools.dnsx import DnsxAdapter

        try:
            normalized_target = DnsxAdapter.normalize_target(target.strip())
        except ValueError as exc:
            raise ValueError(
                f"Core plan domain is not supported by dnsx: {exc}"
            ) from exc
        action = ScopeAction.LOW_IMPACT_DISCOVERY
        expected_action = action.value
        task_type = "dns_resolution"
        tool_id = "dnsx"
        task_input = {}
    elif operation_id == "web.vulnerability_scan":
        target = operator_inputs.get("base_url")
        if not isinstance(target, str) or not target.strip():
            raise ValueError("Saved Core plan has no explicit application URL.")
        from vre.tools.nuclei import NucleiAdapter

        try:
            normalized_target = NucleiAdapter.normalize_target(target.strip())
            NucleiAdapter().build_command(target=normalized_target)
        except (ValueError, UnicodeError) as exc:
            raise ValueError(
                f"Core plan URL is not supported by bounded Nuclei scanning: {exc}"
            ) from exc
        action = ScopeAction.ACTIVE_SCANNING
        expected_action = action.value
        task_type = "web_vulnerability_scan"
        tool_id = "nuclei"
        task_input = {}
    elif operation_id == "network.service_inventory":
        target = operator_inputs.get("target")
        if not isinstance(target, str) or not target.strip():
            raise ValueError("Saved Core plan has no explicit network target.")
        from vre.tools.nmap import NmapAdapter

        try:
            normalized_target = NmapAdapter.normalize_target(target.strip())
            NmapAdapter().build_command(
                target=normalized_target, options={"profile": "quick_tcp"}
            )
        except (ValueError, UnicodeError) as exc:
            raise ValueError(
                f"Core plan target is not supported by bounded Nmap discovery: {exc}"
            ) from exc
        action = ScopeAction.ACTIVE_SCANNING
        expected_action = action.value
        task_type = "network_discovery"
        tool_id = "nmap"
        task_input = {"profile": "quick_tcp", "enrich": True}
    else:
        raise ValueError(
            "No executable Worker adapter is mapped to this Core operation yet."
        )

    execution_gate = plan.get("execution_gate")
    if (
        not isinstance(execution_gate, dict)
        or execution_gate.get("action_category") != expected_action
    ):
        raise ValueError(
            "Core plan action category does not match the selected Worker adapter."
        )
    from vre.core.operating import impact_profile_allows_action

    engagement = get_engagement(engagement_id)
    if engagement is None or engagement.status != "active":
        raise ValueError("Core plan Task handoff requires an active engagement.")
    if not impact_profile_allows_action(
        engagement.execution_impact_profile, action
    ):
        raise ValueError(
            f"Current Engagement impact profile blocks {action.value}."
        )
    lineage = {
        "plan_id": plan_record["plan_id"],
        "plan_sha256": plan_record["plan_sha256"],
        "operation_id": operation_id,
        "entry_point": plan_record["entry_point"],
    }
    task_input.update({
        "aptt_core_operation": lineage,
        "core_operation_inputs": dict(operator_inputs),
        "core_expected_evidence": list(plan.get("expected_evidence", [])),
    })
    return create_task(
        engagement_id=engagement_id,
        task_type=task_type,
        target=normalized_target,
        action=action,
        tool_id=tool_id,
        idempotency_key=f"core-plan-{plan_record['plan_id']}",
        created_by=created_by,
        input_data=task_input,
        approval_required=approval_required,
        third_party=third_party,
    )


def review_core_task_artifact(
    engagement_id: str, plan_id: str, artifact_id: str, *,
    decision: str, evidence_category: str | None,
    allowed_categories: Sequence[str], actor: str, rationale: str,
) -> dict[str, object]:
    """Append an operator review after validating exact plan/task/artifact lineage."""
    normalized_actor, normalized_rationale = actor.strip(), rationale.strip()
    if not normalized_actor or len(normalized_actor) > 256:
        raise ValueError("Review actor must contain 1 to 256 characters.")
    if not normalized_rationale or len(normalized_rationale) > 4000:
        raise ValueError("Review rationale must contain 1 to 4000 characters.")
    if decision not in {"accepted", "rejected"}:
        raise ValueError("Review decision must be accepted or rejected.")
    if (
        decision == "accepted"
        and evidence_category not in set(allowed_categories)
    ):
        raise ValueError(
            "Accepted artifact requires an evidence category produced by this operation."
        )
    if decision == "rejected" and evidence_category is not None:
        raise ValueError("Rejected artifact cannot be assigned an evidence category.")
    plan = get_core_operation_plan(engagement_id, plan_id)
    if plan is None:
        raise ValueError("Core operation plan was not found in this engagement.")
    expected_lineage = {
        "plan_id": plan_id, "plan_sha256": plan["plan_sha256"],
        "operation_id": plan["operation_id"], "entry_point": plan["entry_point"],
    }
    with _connect() as connection:
        row = connection.execute(
            "SELECT a.artifact_id, a.task_id, a.engagement_id, a.content, a.sha256, "
            "a.size_bytes, a.attempt AS artifact_attempt, t.attempt AS task_attempt, "
            "t.status, t.input_json FROM task_artifacts a "
            "JOIN tasks t ON t.task_id = a.task_id "
            "WHERE a.artifact_id = ? AND a.engagement_id = ?",
            (artifact_id, engagement_id),
        ).fetchone()
        if row is None:
            raise ValueError("Task artifact was not found in this engagement.")
        task_input = _json_load(row["input_json"])
        if (
            not isinstance(task_input, dict)
            or task_input.get("aptt_core_operation") != expected_lineage
        ):
            raise ValueError("Task artifact does not belong to the selected Core plan.")
        if row["status"] != TaskStatus.SUCCEEDED.value:
            raise ValueError("Only artifacts from succeeded Tasks can be reviewed.")
        if (
            row["artifact_attempt"] is None
            or row["artifact_attempt"] != row["task_attempt"]
        ):
            raise ValueError(
                "Only artifacts produced by the Task's successful current attempt can be reviewed."
            )
        content = row["content"]
        if not isinstance(content, (bytes, bytearray, memoryview)):
            raise RuntimeError("Core Task artifact content is unavailable.")
        raw_content = bytes(content)
        digest = hashlib.sha256(raw_content).hexdigest()
        if digest != row["sha256"] or len(raw_content) != row["size_bytes"]:
            raise RuntimeError("Core operation Task artifact failed SHA-256 integrity.")
        review_id, now = str(uuid4()), datetime.now(UTC)
        connection.execute(
            "INSERT INTO core_task_artifact_reviews "
            "(review_id, engagement_id, plan_id, task_id, artifact_id, decision, "
            "evidence_category, artifact_sha256, actor, rationale, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (review_id, engagement_id, plan_id, row["task_id"], artifact_id,
             decision, evidence_category, digest, normalized_actor,
             normalized_rationale, now.isoformat()),
        )
    return {
        "review_id": review_id, "engagement_id": engagement_id, "plan_id": plan_id,
        "task_id": row["task_id"], "artifact_id": artifact_id, "decision": decision,
        "evidence_category": evidence_category, "artifact_sha256": digest,
        "attempt": row["artifact_attempt"], "current_attempt": True,
        "actor": normalized_actor, "rationale": normalized_rationale,
        "created_at": now.isoformat(), "integrity_verified": True,
    }


def list_core_task_artifact_reviews(
    engagement_id: str, plan_id: str
) -> dict[str, object]:
    """Return append-only review history and current category grants for one plan."""
    if get_core_operation_plan(engagement_id, plan_id) is None:
        raise ValueError("Core operation plan was not found in this engagement.")
    with _connect() as connection:
        rows = connection.execute(
            "SELECT r.review_id, r.engagement_id, r.plan_id, r.task_id, r.artifact_id, "
            "r.decision, r.evidence_category, r.artifact_sha256, r.actor, r.rationale, "
            "r.created_at, a.attempt AS artifact_attempt, t.attempt AS task_attempt, "
            "(a.attempt IS NOT NULL AND a.attempt = t.attempt) AS current_attempt "
            "FROM core_task_artifact_reviews r "
            "JOIN task_artifacts a ON a.artifact_id = r.artifact_id "
            "AND a.task_id = r.task_id AND a.engagement_id = r.engagement_id "
            "JOIN tasks t ON t.task_id = r.task_id AND t.engagement_id = r.engagement_id "
            "WHERE r.engagement_id = ? AND r.plan_id = ? "
            "ORDER BY r.created_at, r.review_id", (engagement_id, plan_id),
        ).fetchall()
    history: list[dict[str, object]] = []
    latest: dict[str, dict[str, object]] = {}
    for row in rows:
        item = dict(row)
        if isinstance(item["created_at"], datetime):
            item["created_at"] = item["created_at"].isoformat()
        history.append(item)
        latest[str(item["artifact_id"])] = item
    grants = [
        {
            "evidence_category": item["evidence_category"], "artifact_id": item["artifact_id"],
            "artifact_sha256": item["artifact_sha256"], "task_id": item["task_id"],
            "attempt": item["artifact_attempt"],
            "current_attempt": item["current_attempt"],
            "review_id": item["review_id"], "reviewed_by": item["actor"],
            "reviewed_at": item["created_at"], "review_status": "operator_accepted",
        }
        for item in latest.values()
        if item["decision"] == "accepted" and item["evidence_category"]
    ]
    return {"history": history, "current_evidence_grants": grants}


def resolve_core_task_artifact_evidence(
    engagement_id: str,
) -> dict[str, dict[str, object]]:
    """Resolve accepted reviews only when the complete persisted lineage is intact."""
    with _connect() as connection:
        rows = connection.execute(
            "SELECT r.review_id, r.plan_id, r.task_id, r.artifact_id, r.decision, "
            "r.evidence_category, r.artifact_sha256, r.actor, r.created_at, "
            "a.content, a.sha256, a.size_bytes, a.engagement_id AS artifact_engagement_id, "
            "a.task_id AS artifact_task_id, a.attempt AS artifact_attempt, "
            "t.attempt AS task_attempt, t.status, t.engagement_id AS task_engagement_id, "
            "t.target, t.input_json, p.plan_sha256, p.plan_json, p.request_json, "
            "p.operation_id AS plan_operation_id, p.entry_point AS plan_entry_point "
            "FROM core_task_artifact_reviews r "
            "JOIN task_artifacts a ON a.artifact_id = r.artifact_id "
            "AND a.engagement_id = r.engagement_id AND a.task_id = r.task_id "
            "JOIN tasks t ON t.task_id = r.task_id AND t.engagement_id = r.engagement_id "
            "JOIN core_operation_plans p ON p.plan_id = r.plan_id "
            "AND p.engagement_id = r.engagement_id "
            "WHERE r.engagement_id = ? ORDER BY r.created_at, r.review_id",
            (engagement_id,),
        ).fetchall()
    latest: dict[str, Any] = {}
    for row in rows:
        latest[str(row["artifact_id"])] = row

    resolved: dict[str, dict[str, object]] = {}
    for artifact_id, row in latest.items():
        # A later rejection revokes an earlier acceptance. It is not enough
        # that any historical review for this artifact was accepted.
        if row["decision"] != "accepted" or not row["evidence_category"]:
            continue
        if (
            row["artifact_engagement_id"] != engagement_id
            or row["task_engagement_id"] != engagement_id
            or row["artifact_task_id"] != row["task_id"]
        ):
            continue

        content = row["content"]
        if not isinstance(content, (bytes, bytearray, memoryview)):
            raise RuntimeError("Reviewed Core Task artifact content is unavailable.")
        raw_content = bytes(content)
        digest = hashlib.sha256(raw_content).hexdigest()
        if (
            digest != row["sha256"]
            or digest != row["artifact_sha256"]
            or len(raw_content) != row["size_bytes"]
            or row["status"] != TaskStatus.SUCCEEDED.value
            or row["artifact_attempt"] is None
            or row["artifact_attempt"] != row["task_attempt"]
        ):
            raise RuntimeError("Reviewed Core Task artifact failed provenance integrity checks.")

        # Revalidate the immutable plan snapshot at resolution time. The review
        # row alone is not sufficient proof that the Task still has exact lineage.
        plan_payload = _json_load(row["plan_json"])
        canonical_plan = json.dumps(
            plan_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        if hashlib.sha256(canonical_plan).hexdigest() != row["plan_sha256"]:
            raise RuntimeError("Stored Core operation plan failed SHA-256 integrity.")
        expected_lineage = {
            "plan_id": row["plan_id"],
            "plan_sha256": row["plan_sha256"],
            "operation_id": row["plan_operation_id"],
            "entry_point": row["plan_entry_point"],
        }
        task_input = _json_load(row["input_json"])
        lineage = (
            task_input.get("aptt_core_operation")
            if isinstance(task_input, dict) else None
        )
        if lineage != expected_lineage:
            continue

        saved_request = _json_load(row["request_json"])
        planned_inputs = (
            saved_request.get("inputs") if isinstance(saved_request, dict) else None
        )
        operator_inputs = task_input.get("operator_inputs")
        # Task context must match the inputs evaluated by the immutable plan.
        if (
            not isinstance(planned_inputs, dict)
            or not isinstance(operator_inputs, dict)
            or operator_inputs != planned_inputs
        ):
            continue

        # Independently bind the Task target for operations where it represents
        # the same primary context as the planner input.
        operation_id = str(row["plan_operation_id"])
        target_input_key = task_target_input_key(operation_id)
        expected_target = planned_inputs.get(target_input_key) if target_input_key else None
        target_mismatch = str(row["target"]).strip() != str(expected_target).strip()
        if expected_target not in (None, "") and target_mismatch:
            continue

        category = str(row["evidence_category"])
        record = resolved.setdefault(
            category, {"resolver": "operator_reviewed_core_task_artifact", "sources": []}
        )
        record["sources"].append({
            "engagement_id": engagement_id, "plan_id": row["plan_id"],
            "task_id": row["task_id"], "artifact_id": artifact_id,
            "attempt": row["artifact_attempt"],
            "artifact_sha256": digest, "review_id": row["review_id"],
            "reviewed_by": row["actor"],
            "reviewed_at": row["created_at"].isoformat()
            if isinstance(row["created_at"], datetime) else row["created_at"],
            "operation_id": lineage["operation_id"],
            "entry_point": lineage["entry_point"],
            "target": row["target"],
            "domain": operator_inputs.get("domain"),
            "base_url": operator_inputs.get("base_url"),
            "source_ref": operator_inputs.get("source_ref"),
            "cluster_id": operator_inputs.get("cluster_id"),
            "integrity_verified": True, "semantic_review_status": "operator_accepted",
        })
    return resolved


def record_core_operation_handoff(
    engagement_id: str, *, plan_id: str, task_id: str,
    idempotency_key: str, created_by: str,
    source_feedback: dict[str, object] | None = None,
) -> dict[str, object]:
    """Persist an idempotent, lineage-checked Core plan-to-Task handoff."""
    actor, key = created_by.strip(), idempotency_key.strip()
    if not actor or len(actor) > 256 or not key or len(key) > 128:
        raise ValueError("Core handoff requires a valid actor and idempotency key.")
    source_task_id = source_attempt = candidate_key = None
    if source_feedback is not None:
        source_task_id = str(source_feedback.get("source_task_id") or "")
        source_attempt = source_feedback.get("source_attempt")
        candidate_key = str(source_feedback.get("candidate_key") or "")
        source_plan_id = str(source_feedback.get("source_plan_id") or "")
        source_plan_sha256 = str(source_feedback.get("source_plan_sha256") or "")
        if (
            not source_task_id or isinstance(source_attempt, bool)
            or not isinstance(source_attempt, int) or source_attempt < 1
            or not candidate_key or len(candidate_key) > 128
            or not source_plan_id or len(source_plan_sha256) != 64
            or any(char not in "0123456789abcdef" for char in source_plan_sha256)
        ):
            raise ValueError("Core handoff source feedback lineage is incomplete.")
    now = datetime.now(UTC)
    with _connect() as connection:
        engagement = connection.execute(
            "SELECT status FROM engagements WHERE engagement_id = ? FOR UPDATE",
            (engagement_id,),
        ).fetchone()
        if engagement is None or engagement["status"] != "active":
            raise ValueError("Core handoff requires an active Engagement.")
        plan = connection.execute(
            "SELECT operation_id, entry_point, plan_sha256 FROM core_operation_plans "
            "WHERE engagement_id = ? AND plan_id = ?", (engagement_id, plan_id),
        ).fetchone()
        task = connection.execute(
            "SELECT engagement_id, input_json, status, attempt FROM tasks WHERE task_id = ?",
            (task_id,),
        ).fetchone()
        if plan is None or task is None or task["engagement_id"] != engagement_id:
            raise ValueError("Core handoff plan or Task was not found in this Engagement.")
        task_input = _json_load(task["input_json"])
        expected = {
            "plan_id": plan_id, "plan_sha256": plan["plan_sha256"],
            "operation_id": plan["operation_id"], "entry_point": plan["entry_point"],
        }
        if (
            not isinstance(task_input, dict)
            or task_input.get("aptt_core_operation") != expected
            or task_input.get("source_feedback") != source_feedback
        ):
            raise ValueError("Core handoff Task does not preserve saved plan/source lineage.")
        if source_feedback is not None:
            source_task = connection.execute(
                "SELECT task_type, status, attempt, input_json FROM tasks "
                "WHERE task_id = ? AND engagement_id = ? FOR UPDATE",
                (source_task_id, engagement_id),
            ).fetchone()
            if (
                source_task is None or source_task["task_type"] != "core_operation"
                or source_task["status"] != TaskStatus.SUCCEEDED.value
                or source_task["attempt"] != source_attempt
            ):
                raise ValueError(
                    "Worker feedback source is not the current successful Task attempt."
                )
            source_plan = connection.execute(
                "SELECT plan_sha256, operation_id, entry_point FROM core_operation_plans "
                "WHERE engagement_id = ? AND plan_id = ?",
                (engagement_id, source_plan_id),
            ).fetchone()
            source_input = _json_load(source_task["input_json"])
            expected_source_lineage = (
                {
                    "plan_id": source_plan_id,
                    "plan_sha256": source_plan_sha256,
                    "operation_id": source_plan["operation_id"],
                    "entry_point": source_plan["entry_point"],
                }
                if source_plan is not None else None
            )
            if (
                source_plan is None
                or source_plan["plan_sha256"] != source_plan_sha256
                or not isinstance(source_input, dict)
                or source_input.get("aptt_core_operation") != expected_source_lineage
            ):
                raise ValueError(
                    "Worker feedback source Task does not match its immutable Core plan."
                )
            rows = connection.execute(
                "SELECT payload_json FROM task_events WHERE task_id = ? "
                "AND event_type = 'core_operation_candidates_refreshed' "
                "ORDER BY event_id DESC LIMIT 50", (source_task_id,),
            ).fetchall()
            valid_candidate = False
            for row in rows:
                payload = _json_load(row["payload_json"])
                candidates = payload.get("candidates", []) if isinstance(payload, dict) else []
                if (
                    isinstance(payload, dict)
                    and payload.get("source_attempt") == source_attempt
                ):
                    valid_candidate = (
                        payload.get("status") == "completed"
                        and payload.get("source_task_id") == source_task_id
                        and payload.get("engagement_id") == engagement_id
                        and payload.get("source_plan_id") == source_plan_id
                        and payload.get("source_plan_sha256") == source_plan_sha256
                        and isinstance(candidates, list)
                        and any(
                            isinstance(item, dict)
                            and item.get("candidate_key") == candidate_key
                            and item.get("operation_id") == plan["operation_id"]
                            and item.get("entry_point") == plan["entry_point"]
                            for item in candidates
                        )
                    )
                    # The newest event for this attempt is authoritative. An empty
                    # or failed latest snapshot must not revive an older candidate.
                    break
            if not valid_candidate:
                raise ValueError(
                    "Worker feedback candidate is no longer present in the current source snapshot."
                )
        existing = connection.execute(
            "SELECT * FROM core_operation_handoffs "
            "WHERE engagement_id = ? AND plan_id = ?",
            (engagement_id, plan_id),
        ).fetchone()
        if existing is not None:
            if (
                existing["task_id"] != task_id
                or existing["source_task_id"] != source_task_id
                or existing["source_attempt"] != source_attempt
                or existing["source_candidate_key"] != candidate_key
            ):
                raise ValueError("Core plan already has a handoff with different lineage.")
            record = dict(existing)
        else:
            key_conflict = connection.execute(
                "SELECT handoff_id FROM core_operation_handoffs "
                "WHERE engagement_id = ? AND idempotency_key = ?",
                (engagement_id, key),
            ).fetchone()
            if key_conflict is not None:
                raise ValueError("Core handoff idempotency key is bound to another plan.")
            handoff_id = str(uuid4())
            connection.execute(
                "INSERT INTO core_operation_handoffs "
                "(handoff_id, engagement_id, plan_id, task_id, idempotency_key, "
                "created_by, created_at, source_task_id, source_attempt, source_candidate_key) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (handoff_id, engagement_id, plan_id, task_id, key, actor, now,
                 source_task_id, source_attempt, candidate_key),
            )
            record = {
                "handoff_id": handoff_id, "engagement_id": engagement_id,
                "plan_id": plan_id, "task_id": task_id, "idempotency_key": key,
                "created_by": actor, "created_at": now, "source_task_id": source_task_id,
                "source_attempt": source_attempt, "source_candidate_key": candidate_key,
            }
    record["task_status"] = task["status"]
    record["task_attempt"] = task["attempt"]
    record["duplicate"] = record["created_at"] != now
    record["automatic_execution"] = False
    return record


def list_core_operation_handoffs(
    engagement_id: str,
    *,
    plan_id: str | None = None,
    limit: int = 100,
    before_created_at: datetime | None = None,
    before_handoff_id: str | None = None,
) -> list[dict[str, object]]:
    """List a stable page of durable Core handoffs with live Task state.

    The compound timestamp/ID cursor keeps ordering deterministic when multiple
    handoffs share a timestamp and prevents inserts from shifting later pages.
    """
    if (before_created_at is None) != (before_handoff_id is None):
        raise ValueError("Core handoff cursor requires both timestamp and handoff ID.")
    if before_created_at is not None and (
        before_created_at.tzinfo is None or before_created_at.utcoffset() is None
    ):
        raise ValueError("Core handoff cursor timestamp must include a timezone.")
    if before_handoff_id is not None and (
        not isinstance(before_handoff_id, str)
        or not before_handoff_id.strip()
        or len(before_handoff_id) > 36
    ):
        raise ValueError("Core handoff cursor ID is invalid.")
    bounded = max(1, min(limit, 501))
    query = (
        "SELECT h.handoff_id, h.engagement_id, h.plan_id, h.task_id, "
        "h.idempotency_key, h.created_by, h.created_at, h.source_task_id, "
        "h.source_attempt, h.source_candidate_key, p.operation_id, p.entry_point, "
        "t.task_type, t.target, t.tool_id, t.status AS task_status, "
        "t.attempt AS task_attempt, t.error_text, t.updated_at, "
        "(SELECT COUNT(*) FROM task_artifacts a WHERE a.task_id = t.task_id) AS artifact_count "
        "FROM core_operation_handoffs h JOIN core_operation_plans p "
        "ON p.plan_id = h.plan_id AND p.engagement_id = h.engagement_id "
        "JOIN tasks t ON t.task_id = h.task_id AND t.engagement_id = h.engagement_id "
        "WHERE h.engagement_id = ?"
    )
    params: list[object] = [engagement_id]
    if plan_id is not None:
        query += " AND h.plan_id = ?"
        params.append(plan_id)
    if before_created_at is not None and before_handoff_id is not None:
        query += " AND (h.created_at, h.handoff_id) < (?, ?)"
        params.extend((before_created_at, before_handoff_id))
    query += " ORDER BY h.created_at DESC, h.handoff_id DESC LIMIT ?"
    params.append(bounded)
    with _connect() as connection:
        rows = connection.execute(query, params).fetchall()
    return [
        {
            **dict(row),
            "created_at": row["created_at"].isoformat()
            if isinstance(row["created_at"], datetime) else row["created_at"],
            "updated_at": row["updated_at"].isoformat()
            if isinstance(row["updated_at"], datetime) else row["updated_at"],
            "resume_supported": True, "automatic_execution": False,
        }
        for row in rows
    ]


def list_all_engagement_core_operation_handoffs(
    engagement_id: str,
    *,
    plan_id: str | None = None,
    max_events: int = 10_000,
) -> list[dict[str, object]]:
    """Read the complete bounded handoff history through stable keyset pages.

    Refuse to build a silently incomplete Discovery projection when the
    Engagement exceeds the safety bound.
    """
    if isinstance(max_events, bool) or not isinstance(max_events, int) or max_events < 1:
        raise ValueError("Core handoff history bound must be a positive integer.")
    events: list[dict[str, object]] = []
    cursor_created_at: datetime | None = None
    cursor_handoff_id: str | None = None
    while True:
        remaining = max_events - len(events)
        page = list_core_operation_handoffs(
            engagement_id,
            plan_id=plan_id,
            limit=min(500, remaining),
            before_created_at=cursor_created_at,
            before_handoff_id=cursor_handoff_id,
        )
        if not page:
            return events
        events.extend(page)
        last = page[-1]
        created_at = last.get("created_at")
        handoff_id = last.get("handoff_id")
        if not isinstance(created_at, str) or not isinstance(handoff_id, str):
            raise RuntimeError("Core handoff history contains an invalid pagination cursor.")
        try:
            cursor_created_at = datetime.fromisoformat(created_at)
        except ValueError as exc:
            raise RuntimeError("Core handoff history contains an invalid timestamp.") from exc
        if (
            cursor_created_at.tzinfo is None
            or cursor_created_at.utcoffset() is None
            or not handoff_id.strip()
        ):
            raise RuntimeError("Core handoff history contains an invalid pagination cursor.")
        cursor_handoff_id = handoff_id
        if len(page) < min(500, remaining):
            return events
        if len(events) == max_events:
            overflow = list_core_operation_handoffs(
                engagement_id,
                plan_id=plan_id,
                limit=1,
                before_created_at=cursor_created_at,
                before_handoff_id=cursor_handoff_id,
            )
            if overflow:
                raise ValueError(
                    f"Core handoff history exceeds the {max_events}-event safety bound."
                )
            return events


def list_core_operation_task_results(
    engagement_id: str, plan_id: str
) -> list[dict[str, object]]:
    """Return persisted Task results and integrity-checked artifacts for one Core plan.

    Result JSON is lifecycle-persisted but is not independently signed. Artifact
    bytes are re-hashed before being exposed as verified immutable outputs.
    """
    plan = get_core_operation_plan(engagement_id, plan_id)
    if plan is None:
        raise ValueError("Core operation plan was not found in this engagement.")
    expected_lineage = {
        "plan_id": plan_id,
        "plan_sha256": plan["plan_sha256"],
        "operation_id": plan["operation_id"],
        "entry_point": plan["entry_point"],
    }
    with _connect() as connection:
        task_rows = connection.execute(
            "SELECT task_id, task_type, target, tool_id, status, input_json, "
            "result_json, error_text, attempt, created_by, created_at, updated_at, "
            "finished_at FROM tasks WHERE engagement_id = ? ORDER BY created_at, task_id",
            (engagement_id,),
        ).fetchall()

    results: list[dict[str, object]] = []
    for task_row in task_rows:
        task_input = _json_load(task_row["input_json"])
        if not isinstance(task_input, dict):
            continue
        lineage = task_input.get("aptt_core_operation")
        if lineage != expected_lineage:
            continue
        plan_payload = plan.get("plan")
        expected_verified_evidence = (
            plan_payload.get("verified_evidence", [])
            if isinstance(plan_payload, dict) else None
        )
        expected_evidence = (
            plan_payload.get("expected_evidence", [])
            if isinstance(plan_payload, dict) else None
        )
        if (
            task_input.get("verified_evidence") != expected_verified_evidence
            or task_input.get("expected_evidence") != expected_evidence
        ):
            raise RuntimeError(
                "Core operation Task evidence lineage differs from its immutable plan."
            )
        with _connect() as connection:
            artifact_rows = connection.execute(
                "SELECT artifact_id, name, media_type, content, sha256, size_bytes, "
                "attempt, created_at, created_by FROM task_artifacts "
                "WHERE task_id = ? AND engagement_id = ? ORDER BY created_at, artifact_id",
                (task_row["task_id"], engagement_id),
            ).fetchall()
        artifacts: list[dict[str, object]] = []
        for artifact in artifact_rows:
            content = artifact["content"]
            actual_digest = (
                hashlib.sha256(bytes(content)).hexdigest()
                if isinstance(content, (bytes, bytearray, memoryview))
                else None
            )
            integrity_verified = (
                actual_digest == artifact["sha256"]
                and len(bytes(content)) == artifact["size_bytes"]
            ) if actual_digest is not None else False
            if not integrity_verified:
                raise RuntimeError(
                    "Core operation Task artifact failed SHA-256 integrity."
                )
            created_at = artifact["created_at"]
            artifacts.append({
                "artifact_id": artifact["artifact_id"],
                "name": artifact["name"],
                "media_type": artifact["media_type"],
                "sha256": artifact["sha256"],
                "size_bytes": artifact["size_bytes"],
                "attempt": artifact["attempt"],
                "current_attempt": artifact["attempt"] == task_row["attempt"],
                "created_at": (
                    created_at.isoformat()
                    if isinstance(created_at, datetime)
                    else created_at
                ),
                "created_by": artifact["created_by"],
                "integrity_verified": True,
                "semantic_review_status": "not_reviewed",
            })
        result = _json_load(task_row["result_json"]) if task_row["result_json"] else None
        results.append({
            "task_id": task_row["task_id"],
            "task_type": task_row["task_type"],
            "target": task_row["target"],
            "tool_id": task_row["tool_id"],
            "status": task_row["status"],
            "result": result,
            "result_provenance_status": "task_lifecycle_persisted_not_independently_signed",
            "error": task_row["error_text"],
            "attempt": task_row["attempt"],
            "created_by": task_row["created_by"],
            "created_at": (
                task_row["created_at"].isoformat()
                if isinstance(task_row["created_at"], datetime)
                else task_row["created_at"]
            ),
            "updated_at": (
                task_row["updated_at"].isoformat()
                if isinstance(task_row["updated_at"], datetime)
                else task_row["updated_at"]
            ),
            "finished_at": (
                task_row["finished_at"].isoformat()
                if isinstance(task_row["finished_at"], datetime)
                else task_row["finished_at"]
            ) if task_row["finished_at"] is not None else None,
            "plan_lineage": expected_lineage,
            "verified_evidence_lineage": task_input["verified_evidence"],
            "expected_evidence": task_input["expected_evidence"],
            "artifacts": artifacts,
            "evidence_eligible": False,
            "evidence_eligibility_reason": (
                "Task results and artifact integrity are visible, but semantic "
                "review is required before they can satisfy Core prerequisites."
            ),
        })
    return results


def get_kubernetes_assessment_analysis(
    engagement_id: str, analysis_id: str
) -> dict[str, object] | None:
    """Load one full immutable Kubernetes assessment result within its engagement."""
    with _connect() as connection:
        row = connection.execute(
            """
            SELECT * FROM kubernetes_assessment_analyses
            WHERE engagement_id = ? AND analysis_id = ?
            """,
            (engagement_id, analysis_id),
        ).fetchone()
    return (
        _kubernetes_analysis_record(row, include_analysis=True)
        if row is not None else None
    )



def set_engagement_active_stage(
    engagement_id: str, stage_id: str | None
) -> EngagementRecord:
    """Persist the selected stage on an active Engagement for cross-client resume."""
    normalized_stage = validate_stage_id(stage_id) if stage_id is not None else None
    now = datetime.now(UTC)
    with _connect() as connection:
        row = connection.execute(
            "UPDATE engagements SET active_stage_id = ?, updated_at = ? "
            "WHERE engagement_id = ? AND status = 'active' "
            "RETURNING engagement_id",
            (normalized_stage, now, engagement_id),
        ).fetchone()
        if row is None:
            raise ValueError("Only an active Engagement can store its selected stage.")
    updated = get_engagement(engagement_id)
    if updated is None:
        raise ValueError("Engagement not found.")
    return updated


def list_engagement_stage_progress(engagement_id: str) -> list[EngagementStageProgress]:
    """Return all twelve stages in canonical order, including untouched stages."""
    with _connect() as connection:
        if connection.execute(
            "SELECT engagement_id FROM engagements WHERE engagement_id = ?", (engagement_id,)
        ).fetchone() is None:
            raise ValueError("Engagement not found.")
        rows = connection.execute(
            "SELECT * FROM engagement_stage_progress WHERE engagement_id = ?",
            (engagement_id,),
        ).fetchall()
    by_stage = {row["stage_id"]: row for row in rows}
    now = datetime.now(UTC)
    return [
        EngagementStageProgress(
            engagement_id=engagement_id,
            stage_id=stage_id,
            status=by_stage[stage_id]["status"] if stage_id in by_stage else "not_started",
            visit_count=by_stage[stage_id]["visit_count"] if stage_id in by_stage else 0,
            started_at=by_stage[stage_id]["started_at"] if stage_id in by_stage else None,
            completed_at=by_stage[stage_id]["completed_at"] if stage_id in by_stage else None,
            skipped_at=by_stage[stage_id]["skipped_at"] if stage_id in by_stage else None,
            updated_at=by_stage[stage_id]["updated_at"] if stage_id in by_stage else now,
        )
        for stage_id in ASSESSMENT_STAGE_IDS
    ]


def transition_engagement_stage(
    engagement_id: str,
    stage_id: str,
    action: Literal["start", "complete", "skip"],
    *,
    actor: str = "operator",
    reason: str = "",
) -> EngagementStageProgress:
    """Apply one explicit operator stage transition and append its audit event."""
    stage_id = validate_stage_id(stage_id)
    actor = actor.strip()
    reason = reason.strip()
    if not actor or len(actor) > 256:
        raise ValueError("Stage transition actor must contain 1 to 256 characters.")
    if len(reason) > 2000:
        raise ValueError("Stage transition reason cannot exceed 2000 characters.")
    now = datetime.now(UTC)
    with _connect() as connection:
        engagement = connection.execute(
            "SELECT status FROM engagements WHERE engagement_id = ? FOR UPDATE",
            (engagement_id,),
        ).fetchone()
        if engagement is None:
            raise ValueError("Engagement not found.")
        if engagement["status"] != "active":
            raise ValueError("Only active engagements can change stage progress.")
        row = connection.execute(
            "SELECT * FROM engagement_stage_progress "
            "WHERE engagement_id = ? AND stage_id = ? FOR UPDATE",
            (engagement_id, stage_id),
        ).fetchone()
        current = row["status"] if row is not None else "not_started"
        visit_count = int(row["visit_count"]) if row is not None else 0
        started_at = row["started_at"] if row is not None else None
        completed_at = row["completed_at"] if row is not None else None
        skipped_at = row["skipped_at"] if row is not None else None
        if current == "in_progress" and action == "start":
            return EngagementStageProgress(
                engagement_id=engagement_id, stage_id=stage_id, status=current,
                visit_count=visit_count, started_at=started_at,
                completed_at=completed_at, skipped_at=skipped_at,
                updated_at=row["updated_at"],
            )
        next_status, event_type = validate_stage_transition(current, action)
        if action == "start":
            visit_count += 1
            started_at = now
            completed_at = None
            skipped_at = None
        elif action == "complete":
            completed_at = now
        else:
            skipped_at = now
        connection.execute(
            """
            INSERT INTO engagement_stage_progress (
                engagement_id, stage_id, status, visit_count,
                started_at, completed_at, skipped_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT (engagement_id, stage_id) DO UPDATE SET
                status = EXCLUDED.status, visit_count = EXCLUDED.visit_count,
                started_at = EXCLUDED.started_at, completed_at = EXCLUDED.completed_at,
                skipped_at = EXCLUDED.skipped_at, updated_at = EXCLUDED.updated_at
            """,
            (engagement_id, stage_id, next_status, visit_count, started_at,
             completed_at, skipped_at, now),
        )
        connection.execute(
            """
            INSERT INTO engagement_stage_events (
                engagement_id, stage_id, previous_status, new_status,
                event_type, actor, reason, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (engagement_id, stage_id, current, next_status, event_type, actor, reason, now),
        )
    return EngagementStageProgress(
        engagement_id=engagement_id, stage_id=stage_id, status=next_status,
        visit_count=visit_count, started_at=started_at, completed_at=completed_at,
        skipped_at=skipped_at, updated_at=now,
    )


def list_engagement_stage_events(
    engagement_id: str, stage_id: str | None = None
) -> list[EngagementStageEvent]:
    """Return immutable stage transition history in event order."""
    if stage_id is not None:
        stage_id = validate_stage_id(stage_id)
    with _connect() as connection:
        if connection.execute(
            "SELECT engagement_id FROM engagements WHERE engagement_id = ?", (engagement_id,)
        ).fetchone() is None:
            raise ValueError("Engagement not found.")
        if stage_id is None:
            rows = connection.execute(
                "SELECT * FROM engagement_stage_events WHERE engagement_id = ? "
                "ORDER BY event_id", (engagement_id,),
            ).fetchall()
        else:
            rows = connection.execute(
                "SELECT * FROM engagement_stage_events WHERE engagement_id = ? "
                "AND stage_id = ? ORDER BY event_id", (engagement_id, stage_id),
            ).fetchall()
    return [EngagementStageEvent(**dict(row)) for row in rows]
