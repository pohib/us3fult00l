"""Create the initial PostgreSQL workspace and report schema.

Revision ID: 0001_postgresql
Revises:
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0001_postgresql"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "projects",
        sa.Column("project_id", sa.String(36), primary_key=True),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_table(
        "engagements",
        sa.Column("engagement_id", sa.String(36), primary_key=True),
        sa.Column(
            "project_id", sa.String(36), sa.ForeignKey("projects.project_id"), nullable=False
        ),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("objective", sa.Text(), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("assessment_profile", sa.String(16), nullable=False),
        sa.Column("operating_mode", sa.String(16), nullable=False),
        sa.Column("scope_json", postgresql.JSONB(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index(
        "idx_engagements_project", "engagements", ["project_id", "created_at"]
    )
    op.create_table(
        "reports",
        sa.Column("id", sa.BigInteger(), sa.Identity(), primary_key=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("parser", sa.String(64), nullable=False),
        sa.Column("service_count", sa.Integer(), nullable=False),
        sa.Column("finding_count", sa.Integer(), nullable=False),
        sa.Column("vulnerability_count", sa.Integer(), nullable=False),
        sa.Column("report_json", postgresql.JSONB(), nullable=False),
        sa.Column(
            "engagement_id",
            sa.String(36),
            sa.ForeignKey("engagements.engagement_id"),
            nullable=True,
        ),
    )
    op.create_index("idx_reports_engagement", "reports", ["engagement_id", "id"])
    op.create_table(
        "recommendation_statuses",
        sa.Column("recommendation_id", sa.String(64), primary_key=True),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_table(
        "engagement_recommendation_statuses",
        sa.Column(
            "engagement_id",
            sa.String(36),
            sa.ForeignKey("engagements.engagement_id"),
            primary_key=True,
        ),
        sa.Column("recommendation_id", sa.String(64), primary_key=True),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_table(
        "engagement_recommendations",
        sa.Column(
            "engagement_id",
            sa.String(36),
            sa.ForeignKey("engagements.engagement_id"),
            primary_key=True,
        ),
        sa.Column("recommendation_id", sa.String(64), primary_key=True),
        sa.Column("recommendation_json", postgresql.JSONB(), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("occurrence_count", sa.Integer(), nullable=False),
        sa.Column(
            "last_report_id",
            sa.BigInteger(),
            sa.ForeignKey("reports.id"),
            nullable=False,
        ),
    )
    op.create_index(
        "idx_engagement_recommendations_last_seen",
        "engagement_recommendations",
        ["engagement_id", "last_seen"],
    )


def downgrade() -> None:
    op.drop_index(
        "idx_engagement_recommendations_last_seen",
        table_name="engagement_recommendations",
    )
    op.drop_table("engagement_recommendations")
    op.drop_table("engagement_recommendation_statuses")
    op.drop_table("recommendation_statuses")
    op.drop_index("idx_reports_engagement", table_name="reports")
    op.drop_table("reports")
    op.drop_index("idx_engagements_project", table_name="engagements")
    op.drop_table("engagements")
    op.drop_table("projects")
