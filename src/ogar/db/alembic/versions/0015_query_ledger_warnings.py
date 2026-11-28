"""query_ledger.warnings: warnings the SIEM attached to a query answer

A comparison on a multi-valued field makes Elasticsearch drop rows and say so only in a response
header; the warning texts are kept with the ledger row so a "0 rows" answer can be recognised as
incomplete afterwards. NULL on rows written before this migration and on answers without warnings.

Revision ID: 0015
Revises: 0014
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0015"
down_revision: str | None = "0014"
branch_labels: str | None = None
depends_on: str | None = None


def upgrade() -> None:
    op.add_column(
        "query_ledger",
        sa.Column(
            "warnings",
            sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql"),
            nullable=True,
        ),
    )


def downgrade() -> None:
    op.drop_column("query_ledger", "warnings")
