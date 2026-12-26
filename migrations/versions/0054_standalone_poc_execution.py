"""Allow operator execution of standalone PoCs without a campaign."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0054_standalone_poc_execution"
down_revision = "0053_poc_execution_lifecycle"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_constraint(
        "poc_execution_attempts_engagement_id_fkey",
        "poc_execution_attempts",
        type_="foreignkey",
    )
    op.alter_column(
        "poc_execution_attempts",
        "engagement_id",
        existing_type=sa.String(length=36),
        nullable=True,
    )
    op.create_index(
        "uq_poc_execution_standalone_idempotency",
        "poc_execution_attempts",
        ["idempotency_key"],
        unique=True,
        postgresql_where=sa.text("engagement_id IS NULL"),
    )


def downgrade() -> None:
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (
                SELECT 1 FROM poc_execution_attempts WHERE engagement_id IS NULL
            ) THEN
                RAISE EXCEPTION
                    'Cannot downgrade while standalone PoC execution attempts exist';
            END IF;
        END;
        $$;
        """
    )
    op.drop_index(
        "uq_poc_execution_standalone_idempotency",
        table_name="poc_execution_attempts",
    )
    op.alter_column(
        "poc_execution_attempts",
        "engagement_id",
        existing_type=sa.String(length=36),
        nullable=False,
    )
    op.create_foreign_key(
        "poc_execution_attempts_engagement_id_fkey",
        "poc_execution_attempts",
        "engagements",
        ["engagement_id"],
        ["engagement_id"],
        ondelete="RESTRICT",
    )
