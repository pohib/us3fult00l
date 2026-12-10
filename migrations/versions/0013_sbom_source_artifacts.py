"""Persist immutable, content-addressed SBOM source artifacts."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0013_sbom_source_artifacts"
down_revision = "0012_asset_relationships"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "sbom_artifacts",
        sa.Column("sha256", sa.String(length=64), primary_key=True),
        sa.Column("media_type", sa.String(length=128), nullable=False),
        sa.Column("content", sa.LargeBinary(), nullable=False),
        sa.Column("size_bytes", sa.BigInteger(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("sha256 ~ '^[a-f0-9]{64}$'", name="ck_sbom_artifact_sha256"),
        sa.CheckConstraint("size_bytes >= 0", name="ck_sbom_artifact_size"),
        sa.CheckConstraint(
            "octet_length(content) = size_bytes", name="ck_sbom_artifact_content_size"
        ),
    )
    op.create_table(
        "sbom_report_artifacts",
        sa.Column("report_id", sa.Integer(), primary_key=True),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("source_name", sa.String(length=256), nullable=True),
        sa.Column("document_json", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["report_id"], ["reports.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["sha256"], ["sbom_artifacts.sha256"], ondelete="RESTRICT"),
    )
    op.create_index("ix_sbom_report_artifacts_sha256", "sbom_report_artifacts", ["sha256"])


def downgrade() -> None:
    op.drop_index("ix_sbom_report_artifacts_sha256", table_name="sbom_report_artifacts")
    op.drop_table("sbom_report_artifacts")
    op.drop_table("sbom_artifacts")
