"""Persist immutable original source bytes for non-SBOM scan reports."""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0025_report_source_artifacts"
down_revision = "0024_core_review_immutable"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "report_source_artifacts",
        sa.Column("report_id", sa.BigInteger(), primary_key=True),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("media_type", sa.String(length=128), nullable=False),
        sa.Column("source_name", sa.String(length=256), nullable=True),
        sa.Column("content", sa.LargeBinary(), nullable=False),
        sa.Column("size_bytes", sa.BigInteger(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["report_id"], ["reports.id"], ondelete="CASCADE"),
        sa.CheckConstraint("sha256 ~ '^[a-f0-9]{64}$'", name="ck_report_source_sha256"),
        sa.CheckConstraint("size_bytes >= 0", name="ck_report_source_size"),
        sa.CheckConstraint(
            "octet_length(content) = size_bytes", name="ck_report_source_content_size"
        ),
    )
    op.create_index("ix_report_source_sha256", "report_source_artifacts", ["sha256"])


def downgrade() -> None:
    op.drop_index("ix_report_source_sha256", table_name="report_source_artifacts")
    op.drop_table("report_source_artifacts")
