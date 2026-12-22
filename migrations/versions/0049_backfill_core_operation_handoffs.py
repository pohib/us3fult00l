"""Backfill durable handoff history for existing Core plan Tasks.

Revision ID: 0049_backfill_core_operation_handoffs
Revises: 0048_core_operation_handoffs
"""
from __future__ import annotations

from alembic import op

revision = "0049_backfill_core_operation_handoffs"
down_revision = "0048_core_operation_handoffs"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        WITH task_lineage AS (
            SELECT
                t.task_id,
                t.engagement_id,
                p.plan_id,
                t.idempotency_key,
                t.created_by,
                t.created_at,
                NULLIF(t.input_json -> 'source_feedback' ->> 'source_task_id', '')
                    AS source_task_id,
                NULLIF(t.input_json -> 'source_feedback' ->> 'source_attempt', '')
                    AS source_attempt_text,
                NULLIF(t.input_json -> 'source_feedback' ->> 'candidate_key', '')
                    AS source_candidate_key
            FROM tasks AS t
            JOIN core_operation_plans AS p
              ON p.plan_id = t.input_json -> 'aptt_core_operation' ->> 'plan_id'
             AND p.engagement_id = t.engagement_id
            WHERE t.input_json ? 'aptt_core_operation'
        ),
        latest_task_per_plan AS (
            SELECT DISTINCT ON (engagement_id, plan_id)
                task_id,
                engagement_id,
                plan_id,
                idempotency_key,
                created_by,
                created_at,
                CASE
                    WHEN source_task_id IS NOT NULL
                     AND source_attempt_text ~ '^[1-9][0-9]*$'
                     AND source_candidate_key IS NOT NULL
                     AND length(source_candidate_key) <= 128
                    THEN source_task_id
                END AS source_task_id,
                CASE
                    WHEN source_task_id IS NOT NULL
                     AND source_attempt_text ~ '^[1-9][0-9]*$'
                     AND source_candidate_key IS NOT NULL
                     AND length(source_candidate_key) <= 128
                    THEN source_attempt_text::integer
                END AS source_attempt,
                CASE
                    WHEN source_task_id IS NOT NULL
                     AND source_attempt_text ~ '^[1-9][0-9]*$'
                     AND source_candidate_key IS NOT NULL
                     AND length(source_candidate_key) <= 128
                    THEN source_candidate_key
                END AS source_candidate_key
            FROM task_lineage
            ORDER BY engagement_id, plan_id, created_at DESC, task_id DESC
        )
        INSERT INTO core_operation_handoffs (
            handoff_id,
            engagement_id,
            plan_id,
            task_id,
            idempotency_key,
            created_by,
            created_at,
            source_task_id,
            source_attempt,
            source_candidate_key
        )
        SELECT
            task_id,
            engagement_id,
            plan_id,
            task_id,
            idempotency_key,
            created_by,
            created_at,
            source_task_id,
            source_attempt,
            source_candidate_key
        FROM latest_task_per_plan
        ON CONFLICT DO NOTHING
        """
    )


def downgrade() -> None:
    op.execute(
        "DELETE FROM core_operation_handoffs WHERE handoff_id = task_id"
    )
