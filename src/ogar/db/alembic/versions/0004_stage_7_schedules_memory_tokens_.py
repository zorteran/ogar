"""stage 7 schedules memory tokens environments

Revision ID: 0004
Revises: 0003
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0004"
down_revision: str | None = "0003"
branch_labels: str | None = None
depends_on: str | None = None


def upgrade() -> None:
    op.create_table(
        "api_token",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("role", sa.String(length=16), nullable=False),
        sa.Column("token_sha256", sa.String(length=64), nullable=False),
        sa.Column("revoked", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("name"),
        sa.UniqueConstraint("token_sha256"),
    )
    op.create_table(
        "hunt_memory",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("operation_id", sa.Uuid(), nullable=True),
        sa.Column("mission_id", sa.Uuid(), nullable=True),
        sa.Column("kind", sa.String(length=24), nullable=False),
        sa.Column("text", sa.Text(), nullable=False),
        sa.Column("text_hash", sa.String(length=64), nullable=False),
        sa.Column(
            "meta",
            sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql"),
            nullable=False,
        ),
        sa.Column(
            "embedding",
            sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql"),
            nullable=True,
        ),
        sa.Column("classification", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("text_hash"),
    )
    op.create_index(op.f("ix_hunt_memory_mission_id"), "hunt_memory", ["mission_id"], unique=False)
    op.create_index(
        op.f("ix_hunt_memory_operation_id"), "hunt_memory", ["operation_id"], unique=False
    )
    op.create_table(
        "hunt_schedule",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("operation_id", sa.Uuid(), nullable=False),
        sa.Column("mission_id", sa.Uuid(), nullable=False),
        sa.Column("interval_hours", sa.Integer(), nullable=False),
        sa.Column("window_hours", sa.Integer(), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("last_run_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_mission_id", sa.Uuid(), nullable=True),
        sa.Column("created_by", sa.String(length=128), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["mission_id"],
            ["mission.id"],
        ),
        sa.ForeignKeyConstraint(
            ["operation_id"],
            ["operation.id"],
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        op.f("ix_hunt_schedule_operation_id"), "hunt_schedule", ["operation_id"], unique=False
    )
    op.add_column("mission", sa.Column("window_from", sa.DateTime(timezone=True), nullable=True))
    op.add_column("mission", sa.Column("window_to", sa.DateTime(timezone=True), nullable=True))
    op.add_column("mission", sa.Column("parent_mission_id", sa.Uuid(), nullable=True))
    op.add_column(
        "operation",
        sa.Column("environment", sa.String(length=64), server_default="default", nullable=False),
    )
    # pgvector column for hunt-memory recall (dimension depends on the embedding model in use)
    op.execute("ALTER TABLE hunt_memory ADD COLUMN embedding_vec vector")


def downgrade() -> None:
    op.drop_column("operation", "environment")
    op.drop_column("mission", "parent_mission_id")
    op.drop_column("mission", "window_to")
    op.drop_column("mission", "window_from")
    op.drop_index(op.f("ix_hunt_schedule_operation_id"), table_name="hunt_schedule")
    op.drop_table("hunt_schedule")
    op.drop_index(op.f("ix_hunt_memory_operation_id"), table_name="hunt_memory")
    op.drop_index(op.f("ix_hunt_memory_mission_id"), table_name="hunt_memory")
    op.drop_table("hunt_memory")
    op.drop_table("api_token")
