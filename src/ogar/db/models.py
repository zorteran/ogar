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


def as_utc(value: datetime) -> datetime:
    """SQLite returns naive datetimes; Postgres returns aware ones. Normalise to aware UTC."""
    return value if value.tzinfo else value.replace(tzinfo=UTC)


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
    #: which configured environment (SIEM, sensors) the operation belongs to
    environment: Mapped[str] = mapped_column(
        String(64), default="default", server_default="default"
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    #: archived = put away, read-only (None = active); reversible, nothing is deleted
    archived_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    archived_by: Mapped[str | None] = mapped_column(String(128))
    archive_reason: Mapped[str | None] = mapped_column(String(500))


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
    #: configured source (connection) the call went to (ADR-013); NULL on rows written before
    #: multi-source support, which all went to the single source of that time
    source: Mapped[str | None] = mapped_column(String(32))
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
    #: aliases of remote clusters that did not answer fully (cross-cluster search, ADR-013);
    #: NULL = every cluster answered or the query was local-only
    incomplete_clusters: Mapped[list[str] | None] = mapped_column(JsonType)
    #: warnings the SIEM attached to the answer (bounded texts); NULL = none. A "rows dropped"
    #: warning means the result is incomplete (see ogar.backends.warnings).
    warnings: Mapped[list[str] | None] = mapped_column(JsonType)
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


class MissionRow(Base):
    __tablename__ = "mission"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    operation_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("operation.id"), index=True)
    title: Mapped[str] = mapped_column(String(300))
    input_kind: Mapped[str] = mapped_column(String(32))
    input_text: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(16))  # open | queued | running | closed | failed
    summary: Mapped[str | None] = mapped_column(Text)
    report_md: Mapped[str | None] = mapped_column(Text)
    #: optional time window narrower than the operation's (re-runs, recurring hunts)
    window_from: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    window_to: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    parent_mission_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    classification: Mapped[str] = mapped_column(String(64))
    created_by: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class PlannerTodoRow(Base):
    """Planner todolist: survives planner wakes (each wake is a fresh LLM session)."""

    __tablename__ = "planner_todo"

    id: Mapped[int] = mapped_column(BigIntPk, primary_key=True, autoincrement=True)
    mission_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("mission.id", ondelete="CASCADE"), index=True
    )
    text: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(16), default="pending")  # pending|done|dropped
    depends_on: Mapped[dict[str, Any]] = mapped_column(default=dict)  # {"ids": [..]}
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AgentStepRow(Base):
    """Per-step trace of every agent run (LLM turns and tool calls) + token accounting."""

    __tablename__ = "agent_step"
    __table_args__ = (Index("ix_agent_step_mission", "mission_id", "id"),)

    id: Mapped[int] = mapped_column(BigIntPk, primary_key=True, autoincrement=True)
    mission_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    operation_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    intent_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, index=True)
    role: Mapped[str] = mapped_column(String(32))
    run_id: Mapped[uuid.UUID] = mapped_column(Uuid)
    kind: Mapped[str] = mapped_column(String(8))  # llm | tool
    tool_name: Mapped[str | None] = mapped_column(String(64))
    tool_args: Mapped[dict[str, Any] | None]
    text: Mapped[str] = mapped_column(Text)
    ok: Mapped[bool] = mapped_column(default=True)
    prompt_tokens: Mapped[int] = mapped_column(Integer, default=0)
    completion_tokens: Mapped[int] = mapped_column(Integer, default=0)
    cached_tokens: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    duration_ms: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class MissionEventRow(Base):
    """Append-only feed for the UI (SSE) and for anyone replaying what happened."""

    __tablename__ = "mission_event"
    __table_args__ = (Index("ix_mission_event_mission", "mission_id", "id"),)

    id: Mapped[int] = mapped_column(BigIntPk, primary_key=True, autoincrement=True)
    mission_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    operation_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, index=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    kind: Mapped[str] = mapped_column(String(48))
    actor: Mapped[str] = mapped_column(String(128))
    payload: Mapped[dict[str, Any]]


class ActionRequestRow(Base):
    """A write OGAR wants to make. Nothing is executed until a human approves the row."""

    __tablename__ = "action_request"
    __table_args__ = (Index("ix_action_request_op", "operation_id", "status"),)

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    operation_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("operation.id"))
    mission_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    kind: Mapped[str] = mapped_column(String(64))
    summary: Mapped[str] = mapped_column(Text)
    params: Mapped[dict[str, Any]]
    status: Mapped[str] = mapped_column(String(16))  # pending|approved|rejected|executed|failed
    requested_by: Mapped[str] = mapped_column(String(128))
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    decided_by: Mapped[str | None] = mapped_column(String(128))
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    result: Mapped[dict[str, Any] | None]
    classification: Mapped[str] = mapped_column(String(64))


class HuntScheduleRow(Base):
    """Recurring hunt: re-run a mission on a sliding window every N hours."""

    __tablename__ = "hunt_schedule"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    operation_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("operation.id"), index=True)
    mission_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("mission.id"))
    interval_hours: Mapped[int] = mapped_column(Integer)
    window_hours: Mapped[int] = mapped_column(Integer)
    enabled: Mapped[bool] = mapped_column(default=True)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_mission_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    created_by: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class HuntMemoryRow(Base):
    """What past hunts taught us. Embedding is optional (lexical recall works without it)."""

    __tablename__ = "hunt_memory"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    operation_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, index=True)
    mission_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, index=True)
    kind: Mapped[str] = mapped_column(String(24))  # hypothesis | query | gap
    text: Mapped[str] = mapped_column(Text)
    text_hash: Mapped[str] = mapped_column(String(64), unique=True)
    meta: Mapped[dict[str, Any]]
    embedding: Mapped[dict[str, Any] | None]  # {"model": ..., "vector": [...]}
    classification: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ApiTokenRow(Base):
    """API access token. Only the SHA-256 of the token is stored."""

    __tablename__ = "api_token"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(128), unique=True)
    role: Mapped[str] = mapped_column(String(16))  # viewer | analyst | lead | admin
    token_sha256: Mapped[str] = mapped_column(String(64), unique=True)
    revoked: Mapped[bool] = mapped_column(default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class SourceRow(Base):
    """A data source defined in the UI (ADR-020): one SIEM connection and, optionally, its
    Arkime. Sources from the configuration file are not stored here. Secrets (API key, Arkime
    password) are kept encrypted in ``secret_enc``; nothing else in the row is secret."""

    __tablename__ = "source"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(32), unique=True)
    #: environment (a named set of sources) this source belongs to
    environment: Mapped[str] = mapped_column(String(64))
    is_primary: Mapped[bool] = mapped_column(default=False)
    kind: Mapped[str] = mapped_column(String(16))  # elastic | opensearch
    url: Mapped[str] = mapped_column(String(500))
    verify_tls: Mapped[bool] = mapped_column(default=True)
    #: PEM of the CA that signed the cluster certificate (public material)
    ca_pem: Mapped[str | None] = mapped_column(Text)
    kibana_url: Mapped[str | None] = mapped_column(String(500))
    kibana_space: Mapped[str] = mapped_column(String(64), default="default")
    remote_query: Mapped[str] = mapped_column(String(8), default="auto")
    #: Arkime of the source's local data: {"url", "auth", "username"}; None = no Arkime
    arkime: Mapped[dict[str, Any] | None]
    secret_enc: Mapped[str | None] = mapped_column(Text)
    enabled: Mapped[bool] = mapped_column(default=True)
    #: incremented on every change; shown in the UI and the audit trail
    version: Mapped[int] = mapped_column(Integer, default=1)
    created_by: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_by: Mapped[str] = mapped_column(String(128))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class UserAccountRow(Base):
    """Local account (ADR-019). Only a salted scrypt hash of the password is stored."""

    __tablename__ = "user_account"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    #: login name, stored lower-case
    name: Mapped[str] = mapped_column(String(64), unique=True)
    role: Mapped[str] = mapped_column(String(16))  # viewer | analyst | lead | admin
    password_hash: Mapped[str] = mapped_column(String(255))
    disabled: Mapped[bool] = mapped_column(default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    password_changed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class LoginSessionRow(Base):
    """A signed-in session: a bearer token issued by ``/api/login``. Only its SHA-256 is
    stored; the role is fixed at login (a directory group change takes effect at next login)."""

    __tablename__ = "login_session"
    __table_args__ = (Index("ix_login_session_user", "user_name"),)

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    token_sha256: Mapped[str] = mapped_column(String(64), unique=True)
    user_name: Mapped[str] = mapped_column(String(64))
    role: Mapped[str] = mapped_column(String(16))
    origin: Mapped[str] = mapped_column(String(8))  # local | ldap
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    revoked: Mapped[bool] = mapped_column(default=False)


class AssetRow(Base):
    """An asset of an environment (not of one operation): built by discovery, import or by hand."""

    __tablename__ = "asset"
    __table_args__ = (
        UniqueConstraint("environment", "kind", "key", name="uq_asset_key"),
        Index("ix_asset_env_kind", "environment", "kind"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    environment: Mapped[str] = mapped_column(String(64))
    kind: Mapped[str] = mapped_column(String(16))  # host | ip | subnet | account | service
    key: Mapped[str] = mapped_column(String(255))  # normalised by code
    names: Mapped[list[Any]] = mapped_column(JsonType, default=list)
    ips: Mapped[list[Any]] = mapped_column(JsonType, default=list)
    os: Mapped[str | None] = mapped_column(String(128))
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    #: small free-form dicts, e.g. {"dataset": "zeek.connection", "cluster": "dmz"}; capped
    seen_in: Mapped[list[Any]] = mapped_column(JsonType, default=list)
    #: machine-derived roles (Role values, e.g. domain_controller from the directory inventory)
    roles: Mapped[list[Any] | None] = mapped_column(JsonType, default=list)
    origin: Mapped[str] = mapped_column(String(16))  # discovery | import | manual
    classification: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )


class AssetFactRow(Base):
    """A human statement about an asset. Never edited or deleted: only revoked."""

    __tablename__ = "asset_fact"
    __table_args__ = (Index("ix_asset_fact_env", "environment", "subject_kind", "subject"),)

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    environment: Mapped[str] = mapped_column(String(64))
    #: host | ip | cidr | account | process | domain
    subject_kind: Mapped[str] = mapped_column(String(16))
    subject: Mapped[str] = mapped_column(String(255))  # normalised by code
    role: Mapped[str] = mapped_column(String(32))  # controlled vocabulary (knowledge.models.Role)
    statement: Mapped[str] = mapped_column(String(500))
    expected_behaviour: Mapped[str | None] = mapped_column(String(300))
    author_type: Mapped[str] = mapped_column(String(16))
    author_id: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    valid_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_by: Mapped[str | None] = mapped_column(String(128))
    classification: Mapped[str] = mapped_column(String(64))
    #: active | proposed | rejected (ADR-016). Only ``active`` facts are ever context.
    status: Mapped[str] = mapped_column(String(16), default="active", server_default="active")
    #: who proposed it (``agent:reporter``, ``human:anna``); for an accepted fact the author is
    #: the accepting human and this stays
    proposed_by: Mapped[str | None] = mapped_column(String(128))
    #: where the proposal came from, e.g. ``finding:<key>`` or ``mission:<id>``
    source_ref: Mapped[str | None] = mapped_column(String(255))
    decided_by: Mapped[str | None] = mapped_column(String(128))
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    #: why a proposal was rejected
    decision_reason: Mapped[str | None] = mapped_column(String(500))
    #: ATT&CK technique ids the fact explains (ADR-023); null/empty = context only
    explains_techniques: Mapped[list[str] | None] = mapped_column(JsonType, nullable=True)


class FindingReviewRow(Base):
    """An analyst's verdict on a finding identity (``finding_match_key``) within an environment.

    Append-only (a Postgres trigger rejects UPDATE/DELETE, see migration 0008); the latest
    row for a key is the one in force. A review never hides a finding (ADR-016).
    """

    __tablename__ = "finding_review"
    __table_args__ = (Index("ix_finding_review_key", "environment", "finding_key", "created_at"),)

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    environment: Mapped[str] = mapped_column(String(64))
    operation_id: Mapped[uuid.UUID] = mapped_column(Uuid, index=True)
    mission_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    finding_key: Mapped[str] = mapped_column(String(80))
    finding_title: Mapped[str] = mapped_column(String(300))
    verdict: Mapped[str] = mapped_column(String(16))  # confirmed | false_positive | benign
    reason: Mapped[str] = mapped_column(String(500))
    reviewer: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    classification: Mapped[str] = mapped_column(String(64))
