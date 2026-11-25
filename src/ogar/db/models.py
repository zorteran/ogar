"""SQLAlchemy models. JSONB on Postgres, plain JSON elsewhere (unit tests use SQLite)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    JSON,
    BigInteger,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

JsonType = JSON().with_variant(JSONB(), "postgresql")
BigIntPk = BigInteger().with_variant(Integer(), "sqlite")


def utcnow() -> datetime:
    return datetime.now(UTC)


class Base(DeclarativeBase):
    type_annotation_map = {dict[str, Any]: JsonType}  # noqa: RUF012


class OperationRow(Base):
    __tablename__ = "operation"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(200), unique=True)
    phase: Mapped[str] = mapped_column(String(32))
    classification: Mapped[str] = mapped_column(String(64))
    team: Mapped[str | None] = mapped_column(String(200))
    scope: Mapped[dict[str, Any]]
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class GraphNodeRow(Base):
    """One table for the environment, threat and hunt graphs (ADR-003).

    ``scope`` is the operation id (as text) for env/hunt nodes and ``"global"`` for the
    threat graph, so the dedup constraint works without NULL semantics.
    """

    __tablename__ = "graph_node"
    __table_args__ = (
        UniqueConstraint("graph", "scope", "kind", "dedup_key", name="uq_graph_node_dedup"),
        Index("ix_graph_node_kind", "graph", "scope", "kind"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    graph: Mapped[str] = mapped_column(String(16))
    scope: Mapped[str] = mapped_column(String(64))
    mission_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    kind: Mapped[str] = mapped_column(String(48))
    dedup_key: Mapped[str] = mapped_column(String(512))
    props: Mapped[dict[str, Any]]
    classification: Mapped[str] = mapped_column(String(64))
    created_by: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )


class GraphEdgeRow(Base):
    __tablename__ = "graph_edge"
    __table_args__ = (
        UniqueConstraint("src_id", "dst_id", "kind", name="uq_graph_edge"),
        Index("ix_graph_edge_dst", "dst_id", "kind"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    src_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("graph_node.id", ondelete="CASCADE"))
    dst_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("graph_node.id", ondelete="CASCADE"))
    kind: Mapped[str] = mapped_column(String(48))
    props: Mapped[dict[str, Any]]
    created_by: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class HuntAnchorRow(Base):
    __tablename__ = "hunt_anchor"

    hunt_node_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("graph_node.id", ondelete="CASCADE"), primary_key=True
    )
    target_node_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("graph_node.id", ondelete="CASCADE"), primary_key=True, index=True
    )
    kind: Mapped[str] = mapped_column(String(48), primary_key=True)


class EvidenceObjectRow(Base):
    __tablename__ = "evidence_object"

    sha256: Mapped[str] = mapped_column(String(64), primary_key=True)
    size: Mapped[int] = mapped_column(BigInteger)
    media_type: Mapped[str] = mapped_column(String(128))
    storage_uri: Mapped[str] = mapped_column(Text)
    classification: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class QueryLedgerRow(Base):
    __tablename__ = "query_ledger"
    __table_args__ = (
        Index("ix_ledger_intent", "intent_id"),
        Index("ix_ledger_mission", "mission_id"),
        Index("ix_ledger_op_created", "operation_id", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    operation_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("operation.id"))
    mission_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    intent_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    actor: Mapped[str] = mapped_column(String(128))
    backend: Mapped[str] = mapped_column(String(32))
    language: Mapped[str] = mapped_column(String(16))
    query_text: Mapped[str] = mapped_column(Text)
    query_hash: Mapped[str] = mapped_column(String(64), index=True)
    time_from: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    time_to: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    target: Mapped[str | None] = mapped_column(Text)
    duration_ms: Mapped[int | None] = mapped_column(Integer)
    hit_count: Mapped[int | None] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String(32))
    reject_reason: Mapped[str | None] = mapped_column(Text)
    evidence_ref: Mapped[str | None] = mapped_column(ForeignKey("evidence_object.sha256"))
    classification: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AuditLogRow(Base):
    """Append-only (a Postgres trigger rejects UPDATE/DELETE, see the first migration)."""

    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(BigIntPk, primary_key=True, autoincrement=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    actor_type: Mapped[str] = mapped_column(String(16))
    actor_id: Mapped[str] = mapped_column(String(128))
    action: Mapped[str] = mapped_column(String(64), index=True)
    object_ref: Mapped[str | None] = mapped_column(String(256))
    operation_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, index=True)
    outcome: Mapped[str] = mapped_column(String(32))
    detail: Mapped[dict[str, Any]]
