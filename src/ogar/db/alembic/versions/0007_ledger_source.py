"""multi-source: the query ledger records which configured source a call went to

Revision ID: 0007
Revises: 0006
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision: str = "0007"
down_revision: str | None = "0006"
branch_labels: str | None = None
depends_on: str | None = None


def upgrade() -> None:
    op.add_column("query_ledger", sa.Column("source", sa.String(length=32), nullable=True))


def downgrade() -> None:
    op.drop_column("query_ledger", "source")
