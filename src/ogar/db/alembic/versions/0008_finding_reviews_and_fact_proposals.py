"""finding reviews (append-only) and proposed facts (ADR-016)

Revision ID: 0008
Revises: 0007
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision: str = "0008"
down_revision: str | None = "0007"
branch_labels: str | None = None
depends_on: str | None = None


def upgrade() -> None:
    op.create_table(
        "finding_review",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("environment", sa.String(length=64), nullable=False),
        sa.Column("operation_id", sa.Uuid(), nullable=False),
        sa.Column("mission_id", sa.Uuid(), nullable=True),
        sa.Column("finding_key", sa.String(length=80), nullable=False),
        sa.Column("finding_title", sa.String(length=300), nullable=False),
        sa.Column("verdict", sa.String(length=16), nullable=False),
        sa.Column("reason", sa.String(length=500), nullable=False),
        sa.Column("reviewer", sa.String(length=128), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("classification", sa.String(length=64), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_finding_review_key",
        "finding_review",
        ["environment", "finding_key", "created_at"],
        unique=False,
    )
    op.create_index(
        op.f("ix_finding_review_operation_id"), "finding_review", ["operation_id"], unique=False
    )
    # like audit_log: a review is never edited or deleted, a later one supersedes it
    op.execute(
        """
        CREATE FUNCTION ogar_finding_review_immutable() RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION 'finding_review is append-only';
        END;
        $$ LANGUAGE plpgsql
        """
    )
    op.execute(
        """
        CREATE TRIGGER finding_review_immutable
        BEFORE UPDATE OR DELETE OR TRUNCATE ON finding_review
        FOR EACH STATEMENT EXECUTE FUNCTION ogar_finding_review_immutable()
        """
    )
    op.add_column(
        "asset_fact",
        sa.Column("status", sa.String(length=16), server_default="active", nullable=False),
    )
    op.add_column("asset_fact", sa.Column("proposed_by", sa.String(length=128), nullable=True))
    op.add_column("asset_fact", sa.Column("source_ref", sa.String(length=255), nullable=True))
    op.add_column("asset_fact", sa.Column("decided_by", sa.String(length=128), nullable=True))
    op.add_column("asset_fact", sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("asset_fact", sa.Column("decision_reason", sa.String(length=500), nullable=True))


def downgrade() -> None:
    # without the status column a proposed or rejected fact would read as active context
    op.execute("DELETE FROM asset_fact WHERE status <> 'active'")
    op.drop_column("asset_fact", "decision_reason")
    op.drop_column("asset_fact", "decided_at")
    op.drop_column("asset_fact", "decided_by")
    op.drop_column("asset_fact", "source_ref")
    op.drop_column("asset_fact", "proposed_by")
    op.drop_column("asset_fact", "status")
    op.execute("DROP TRIGGER IF EXISTS finding_review_immutable ON finding_review")
    op.execute("DROP FUNCTION IF EXISTS ogar_finding_review_immutable()")
    op.drop_index(op.f("ix_finding_review_operation_id"), table_name="finding_review")
    op.drop_index("ix_finding_review_key", table_name="finding_review")
    op.drop_table("finding_review")
