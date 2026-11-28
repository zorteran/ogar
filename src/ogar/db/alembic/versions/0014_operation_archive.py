"""operation archive: archived_at / archived_by / archive_reason on operation

Archiving is reversible and read-only (enforced in the service layer). ``audit_log.operation_id``
has never been a foreign key, so deleting an (empty) operation leaves its audit rows intact and
needs no change there.

Revision ID: 0014
Revises: 0013
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision: str = "0014"
down_revision: str | None = "0013"
branch_labels: str | None = None
depends_on: str | None = None


def upgrade() -> None:
    op.add_column("operation", sa.Column("archived_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("operation", sa.Column("archived_by", sa.String(length=128), nullable=True))
    op.add_column("operation", sa.Column("archive_reason", sa.String(length=500), nullable=True))


def downgrade() -> None:
    op.drop_column("operation", "archive_reason")
    op.drop_column("operation", "archived_by")
    op.drop_column("operation", "archived_at")
