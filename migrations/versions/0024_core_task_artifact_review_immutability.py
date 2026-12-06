"""Enforce database-level immutability for Core Task artifact reviews."""

from __future__ import annotations

from alembic import op

revision = "0024_core_task_artifact_review_immutability"
down_revision = "0023_core_task_artifact_reviews"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE FUNCTION prevent_core_task_artifact_review_mutation() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'Core Task artifact review history is append-only';
        END;
        $$;
        """
    )
    op.execute(
        "CREATE TRIGGER core_task_artifact_reviews_append_only "
        "BEFORE UPDATE OR DELETE ON core_task_artifact_reviews "
        "FOR EACH ROW EXECUTE FUNCTION prevent_core_task_artifact_review_mutation()"
    )


def downgrade() -> None:
    op.execute(
        "DROP TRIGGER IF EXISTS core_task_artifact_reviews_append_only "
        "ON core_task_artifact_reviews"
    )
    op.execute(
        "DROP FUNCTION IF EXISTS prevent_core_task_artifact_review_mutation()"
    )
