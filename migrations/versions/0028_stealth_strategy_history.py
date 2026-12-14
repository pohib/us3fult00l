"""Add versioned append-only Engagement Stealth Strategy history."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0028_stealth_strategy_history"
down_revision = "0027_campaign_stealth_strategy"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "engagements",
        sa.Column(
            "stealth_strategy_version",
            sa.Integer(),
            nullable=False,
            server_default="1",
        ),
    )
    op.create_check_constraint(
        "ck_engagement_stealth_strategy_version_positive",
        "engagements",
        "stealth_strategy_version >= 1",
    )
    op.create_table(
        "engagement_stealth_strategy_events",
        sa.Column("event_id", sa.BigInteger(), primary_key=True, autoincrement=True),
        sa.Column("engagement_id", sa.String(36), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("actor", sa.String(256), nullable=False),
        sa.Column("change_reason", sa.String(2000), nullable=False),
        sa.Column("previous_strategy_json", postgresql.JSONB(), nullable=True),
        sa.Column("strategy_json", postgresql.JSONB(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["engagement_id"], ["engagements.engagement_id"], ondelete="RESTRICT"
        ),
        sa.UniqueConstraint("engagement_id", "version"),
        sa.CheckConstraint("version >= 1", name="ck_stealth_strategy_event_version_positive"),
    )
    op.create_index(
        "idx_engagement_stealth_strategy_events",
        "engagement_stealth_strategy_events",
        ["engagement_id", "version"],
    )
    op.execute(
        """
        INSERT INTO engagement_stealth_strategy_events (
            engagement_id, version, actor, change_reason,
            previous_strategy_json, strategy_json, created_at
        )
        SELECT engagement_id, 1, 'migration',
               'Initial strategy snapshot recorded during migration',
               NULL, stealth_strategy_json, updated_at
        FROM engagements
        """
    )
    op.execute(
        """
        CREATE FUNCTION prevent_stealth_strategy_history_mutation() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'Stealth Strategy history is append-only';
        END;
        $$;
        """
    )
    op.execute(
        "CREATE TRIGGER engagement_stealth_strategy_events_append_only "
        "BEFORE UPDATE OR DELETE ON engagement_stealth_strategy_events "
        "FOR EACH ROW EXECUTE FUNCTION prevent_stealth_strategy_history_mutation()"
    )


def downgrade() -> None:
    op.execute(
        "DROP TRIGGER IF EXISTS engagement_stealth_strategy_events_append_only "
        "ON engagement_stealth_strategy_events"
    )
    op.execute("DROP FUNCTION IF EXISTS prevent_stealth_strategy_history_mutation()")
    op.drop_index(
        "idx_engagement_stealth_strategy_events",
        table_name="engagement_stealth_strategy_events",
    )
    op.drop_table("engagement_stealth_strategy_events")
    op.drop_constraint(
        "ck_engagement_stealth_strategy_version_positive",
        "engagements",
        type_="check",
    )
    op.drop_column("engagements", "stealth_strategy_version")
