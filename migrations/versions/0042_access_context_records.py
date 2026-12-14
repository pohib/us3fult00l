"""Persist engagement-scoped post-access context and immutable lifecycle events."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0042_access_context_records"
down_revision = "0041_nuclei_resolved_ip_links"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "access_contexts",
        sa.Column("session_id", sa.String(36), primary_key=True),
        sa.Column("engagement_id", sa.String(36), nullable=False),
        sa.Column("asset_id", sa.String(36), nullable=True),
        sa.Column("principal", sa.String(256), nullable=False),
        sa.Column("method", sa.String(32), nullable=False),
        sa.Column("privilege", sa.String(32), nullable=False),
        sa.Column("state", sa.String(24), nullable=False),
        sa.Column("source", sa.String(128), nullable=False),
        sa.Column("actor", sa.String(256), nullable=False),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "evidence_record_ids", postgresql.JSONB(), nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "context_json", postgresql.JSONB(), nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint(
            "engagement_id", "session_id", name="uq_access_contexts_engagement_session"
        ),
        sa.ForeignKeyConstraint(
            ["engagement_id"], ["engagements.engagement_id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["engagement_id", "asset_id"],
            ["engagement_assets.engagement_id", "engagement_assets.asset_id"],
            ondelete="RESTRICT",
            name="fk_access_contexts_engagement_asset",
        ),
        sa.CheckConstraint(
            "method IN ('ssh', 'rdp', 'winrm', 'smb', 'http', 'database', "
            "'kubernetes', 'cloud_console', 'local', 'other')",
            name="ck_access_contexts_method",
        ),
        sa.CheckConstraint(
            "privilege IN ('unknown', 'user', 'administrator', 'root', 'service', 'system')",
            name="ck_access_contexts_privilege",
        ),
        sa.CheckConstraint(
            "state IN ('observed', 'validated', 'expired', 'revoked', 'inconclusive')",
            name="ck_access_contexts_state",
        ),
        sa.CheckConstraint("length(trim(principal)) > 0", name="ck_access_contexts_principal"),
        sa.CheckConstraint("length(trim(source)) > 0", name="ck_access_contexts_source"),
        sa.CheckConstraint("length(trim(actor)) > 0", name="ck_access_contexts_actor"),
    )
    op.create_index(
        "ix_access_contexts_engagement_state",
        "access_contexts", ["engagement_id", "state", "updated_at"],
    )
    op.create_table(
        "access_context_events",
        sa.Column("event_id", sa.String(36), primary_key=True),
        sa.Column("engagement_id", sa.String(36), nullable=False),
        sa.Column("session_id", sa.String(36), nullable=False),
        sa.Column("from_state", sa.String(24), nullable=True),
        sa.Column("to_state", sa.String(24), nullable=False),
        sa.Column("actor", sa.String(256), nullable=False),
        sa.Column("reason", sa.String(2000), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["engagement_id", "session_id"],
            ["access_contexts.engagement_id", "access_contexts.session_id"],
            ondelete="RESTRICT",
            name="fk_access_context_events_context",
        ),
        sa.CheckConstraint(
            "to_state IN ('observed', 'validated', 'expired', 'revoked', 'inconclusive')",
            name="ck_access_context_events_to_state",
        ),
        sa.CheckConstraint(
            "from_state IS NULL OR from_state IN "
            "('observed', 'validated', 'expired', 'revoked', 'inconclusive')",
            name="ck_access_context_events_from_state",
        ),
        sa.CheckConstraint("length(trim(actor)) > 0", name="ck_access_context_events_actor"),
        sa.CheckConstraint("length(trim(reason)) > 0", name="ck_access_context_events_reason"),
    )
    op.create_index(
        "ix_access_context_events_session_time",
        "access_context_events", ["engagement_id", "session_id", "created_at", "event_id"],
    )
    op.execute(
        """
        CREATE FUNCTION prevent_access_context_event_mutation() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'Access Context events are append-only';
        END;
        $$;
        """
    )
    op.execute(
        "CREATE TRIGGER access_context_events_append_only "
        "BEFORE UPDATE OR DELETE ON access_context_events "
        "FOR EACH ROW EXECUTE FUNCTION prevent_access_context_event_mutation()"
    )


def downgrade() -> None:
    op.execute(
        "DROP TRIGGER IF EXISTS access_context_events_append_only ON access_context_events"
    )
    op.execute("DROP FUNCTION IF EXISTS prevent_access_context_event_mutation()")
    op.drop_index("ix_access_context_events_session_time", table_name="access_context_events")
    op.drop_table("access_context_events")
    op.drop_index("ix_access_contexts_engagement_state", table_name="access_contexts")
    op.drop_table("access_contexts")
