"""Allow verified evidence attachment and analyst review lifecycle events."""

from __future__ import annotations

from alembic import op

revision = "0021_evidence_gap_review_events"
down_revision = "0020_evidence_gap_lifecycle"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_constraint(
        "ck_evidence_gap_event_type", "evidence_gap_events", type_="check"
    )
    op.create_check_constraint(
        "ck_evidence_gap_event_type",
        "evidence_gap_events",
        "event_type IN ('observed', 'status_changed', 'reopened', "
        "'evidence_attached', 'evidence_reviewed')",
    )


def downgrade() -> None:
    op.drop_constraint(
        "ck_evidence_gap_event_type", "evidence_gap_events", type_="check"
    )
    op.create_check_constraint(
        "ck_evidence_gap_event_type",
        "evidence_gap_events",
        "event_type IN ('observed', 'status_changed', 'reopened')",
    )
