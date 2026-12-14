"""Merge the independent task retry and CWE hypothesis migration heads.

Revision ID: 0009_merge_task_retry_and_cwe
Revises: 0008_cwe_hypotheses, 0008_remove_task_retry_cap
"""

revision = "0009_merge_task_retry_and_cwe"
down_revision = ("0008_cwe_hypotheses", "0008_remove_task_retry_cap")
branch_labels = None
depends_on = None


def upgrade() -> None:
    pass


def downgrade() -> None:
    pass
