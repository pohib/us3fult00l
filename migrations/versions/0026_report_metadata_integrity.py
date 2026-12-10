"""Bind normalized report metadata to immutable source artifact records."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0026_report_metadata_integrity"
down_revision = "0025_report_source_artifacts"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "report_source_artifacts",
        sa.Column("normalized_report_sha256", sa.String(length=64), nullable=True),
    )
    op.add_column(
        "sbom_report_artifacts",
        sa.Column("normalized_report_sha256", sa.String(length=64), nullable=True),
    )
    op.add_column(
        "sbom_report_artifacts",
        sa.Column("document_sha256", sa.String(length=64), nullable=True),
    )
    op.create_check_constraint(
        "ck_report_source_normalized_sha256",
        "report_source_artifacts",
        "normalized_report_sha256 IS NULL OR normalized_report_sha256 ~ '^[a-f0-9]{64}$'",
    )
    op.create_check_constraint(
        "ck_sbom_report_normalized_sha256",
        "sbom_report_artifacts",
        "normalized_report_sha256 IS NULL OR normalized_report_sha256 ~ '^[a-f0-9]{64}$'",
    )
    op.create_check_constraint(
        "ck_sbom_report_document_sha256",
        "sbom_report_artifacts",
        "document_sha256 IS NULL OR document_sha256 ~ '^[a-f0-9]{64}$'",
    )


def downgrade() -> None:
    op.drop_constraint(
        "ck_sbom_report_document_sha256", "sbom_report_artifacts", type_="check"
    )
    op.drop_constraint(
        "ck_sbom_report_normalized_sha256", "sbom_report_artifacts", type_="check"
    )
    op.drop_constraint(
        "ck_report_source_normalized_sha256", "report_source_artifacts", type_="check"
    )
    op.drop_column("sbom_report_artifacts", "document_sha256")
    op.drop_column("sbom_report_artifacts", "normalized_report_sha256")
    op.drop_column("report_source_artifacts", "normalized_report_sha256")
