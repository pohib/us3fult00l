"""Persist immutable ordered Attack Path Claims."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0038_attack_path_claims"
down_revision = "0037_evidence_records"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "attack_path_claims",
        sa.Column("claim_id", sa.String(36), primary_key=True),
        sa.Column("engagement_id", sa.String(36), nullable=False),
        sa.Column("source_asset_id", sa.String(36), nullable=False),
        sa.Column("terminal_asset_id", sa.String(36), nullable=False),
        sa.Column("relationship_ids", postgresql.ARRAY(sa.String(36)), nullable=False),
        sa.Column("impact_objective", sa.String(512), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_by", sa.String(256), nullable=False),
        sa.UniqueConstraint(
            "engagement_id", "claim_id", name="uq_attack_path_claims_engagement_claim"
        ),
        sa.ForeignKeyConstraint(
            ["engagement_id"], ["engagements.engagement_id"], ondelete="RESTRICT"
        ),
        sa.CheckConstraint(
            "source_asset_id <> terminal_asset_id",
            name="ck_attack_path_claims_distinct_endpoints",
        ),
        sa.CheckConstraint(
            "cardinality(relationship_ids) BETWEEN 1 AND 64 "
            "AND array_position(relationship_ids, NULL) IS NULL",
            name="ck_attack_path_claims_relationship_ids",
        ),
    )
    op.create_index(
        "ix_attack_path_claims_engagement_created",
        "attack_path_claims",
        ["engagement_id", "created_at", "claim_id"],
    )
    op.execute(
        """
        CREATE FUNCTION prevent_attack_path_claim_mutation() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'Attack Path Claims are append-only';
        END;
        $$;
        """
    )
    op.execute(
        "CREATE TRIGGER attack_path_claims_append_only "
        "BEFORE UPDATE OR DELETE ON attack_path_claims "
        "FOR EACH ROW EXECUTE FUNCTION prevent_attack_path_claim_mutation()"
    )


def downgrade() -> None:
    op.execute(
        "DROP TRIGGER IF EXISTS attack_path_claims_append_only ON attack_path_claims"
    )
    op.execute("DROP FUNCTION IF EXISTS prevent_attack_path_claim_mutation()")
    op.drop_index(
        "ix_attack_path_claims_engagement_created", table_name="attack_path_claims"
    )
    op.drop_table("attack_path_claims")
