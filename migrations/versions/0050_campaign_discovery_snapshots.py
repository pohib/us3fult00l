"""Persist immutable campaign Discovery snapshots and revision history."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0050_campaign_discovery_snapshots"
down_revision = "0049_core_handoff_backfill"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "campaign_discovery_snapshots",
        sa.Column("snapshot_id", sa.String(36), primary_key=True),
        sa.Column("engagement_id", sa.String(36), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("snapshot_json", postgresql.JSONB(), nullable=False),
        sa.Column("snapshot_sha256", sa.String(64), nullable=False),
        sa.Column("created_by", sa.String(256), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["engagement_id"], ["engagements.engagement_id"], ondelete="RESTRICT"
        ),
        sa.UniqueConstraint(
            "engagement_id", "revision",
            name="uq_campaign_discovery_snapshot_revision",
        ),
        sa.CheckConstraint("revision > 0", name="ck_campaign_discovery_snapshot_revision"),
        sa.CheckConstraint(
            "snapshot_sha256 ~ '^[a-f0-9]{64}$'",
            name="ck_campaign_discovery_snapshot_sha256",
        ),
    )
    op.create_index(
        "ix_campaign_discovery_snapshots_engagement_created",
        "campaign_discovery_snapshots",
        ["engagement_id", "created_at", "revision"],
    )
    op.execute(
        """
        CREATE FUNCTION prevent_campaign_discovery_snapshot_mutation() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'Campaign Discovery snapshots are append-only';
        END;
        $$;
        """
    )
    op.execute(
        "CREATE TRIGGER campaign_discovery_snapshots_append_only "
        "BEFORE UPDATE OR DELETE ON campaign_discovery_snapshots "
        "FOR EACH ROW EXECUTE FUNCTION prevent_campaign_discovery_snapshot_mutation()"
    )


def downgrade() -> None:
    op.execute(
        "DROP TRIGGER IF EXISTS campaign_discovery_snapshots_append_only "
        "ON campaign_discovery_snapshots"
    )
    op.execute("DROP FUNCTION IF EXISTS prevent_campaign_discovery_snapshot_mutation()")
    op.drop_index(
        "ix_campaign_discovery_snapshots_engagement_created",
        table_name="campaign_discovery_snapshots",
    )
    op.drop_table("campaign_discovery_snapshots")
