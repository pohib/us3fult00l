"""Persist immutable Kubernetes assessment analysis snapshots."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0019_kubernetes_assessment_history"
down_revision = "0018_kubernetes_rbac_inventory"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "kubernetes_assessment_analyses",
        sa.Column("analysis_id", sa.String(length=36), primary_key=True),
        sa.Column("engagement_id", sa.String(length=36), nullable=False),
        sa.Column("cluster_id", sa.String(length=256), nullable=False),
        sa.Column("previous_source_sha256", sa.String(length=64), nullable=False),
        sa.Column("current_source_sha256", sa.String(length=64), nullable=False),
        sa.Column("audit_source_sha256", sa.String(length=64), nullable=False),
        sa.Column("analysis_sha256", sa.String(length=64), nullable=False),
        sa.Column("previous_source_size_bytes", sa.Integer(), nullable=False),
        sa.Column("current_source_size_bytes", sa.Integer(), nullable=False),
        sa.Column("audit_source_size_bytes", sa.Integer(), nullable=False),
        sa.Column("previous_captured_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("current_captured_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("analyzer_version", sa.String(length=32), nullable=False),
        sa.Column("analysis_json", postgresql.JSONB(), nullable=False),
        sa.Column("created_by", sa.String(length=256), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["engagement_id"], ["engagements.engagement_id"], ondelete="CASCADE"
        ),
        sa.CheckConstraint(
            "length(previous_source_sha256) = 64", name="ck_k8s_analysis_previous_sha"
        ),
        sa.CheckConstraint(
            "length(current_source_sha256) = 64", name="ck_k8s_analysis_current_sha"
        ),
        sa.CheckConstraint(
            "length(analysis_sha256) = 64", name="ck_k8s_analysis_result_sha"
        ),
        sa.CheckConstraint("length(audit_source_sha256) = 64", name="ck_k8s_analysis_audit_sha"),
        sa.CheckConstraint(
            "previous_source_size_bytes > 0 AND current_source_size_bytes > 0 "
            "AND audit_source_size_bytes > 0",
            name="ck_k8s_analysis_source_sizes",
        ),
        sa.CheckConstraint(
            "current_captured_at > previous_captured_at",
            name="ck_k8s_analysis_capture_window",
        ),
    )
    op.create_index(
        "ix_k8s_assessment_analyses_engagement",
        "kubernetes_assessment_analyses",
        ["engagement_id", "created_at", "analysis_id"],
    )
    op.create_index(
        "ix_k8s_assessment_analyses_cluster",
        "kubernetes_assessment_analyses",
        ["engagement_id", "cluster_id", "created_at"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_k8s_assessment_analyses_cluster",
        table_name="kubernetes_assessment_analyses",
    )
    op.drop_index(
        "ix_k8s_assessment_analyses_engagement",
        table_name="kubernetes_assessment_analyses",
    )
    op.drop_table("kubernetes_assessment_analyses")
