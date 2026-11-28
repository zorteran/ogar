"""Core domain models shared by every layer (no I/O here)."""

from __future__ import annotations

import re
import uuid
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class Actor(BaseModel):
    """Who did something: a human analyst, an agent role, or the system itself."""

    model_config = ConfigDict(frozen=True)

    type: Literal["human", "agent", "system"]
    id: str

    def __str__(self) -> str:
        return f"{self.type}:{self.id}"


SYSTEM = Actor(type="system", id="ogar")


class Phase(StrEnum):
    PREPARE = "prepare"
    TERRAIN = "terrain"
    HUNT = "hunt"
    HANDOVER = "handover"
    AAR = "aar"


class Limits(BaseModel):
    """Per-operation query budget. Enforced by the guard, never by the LLM."""

    max_rows: int = Field(default=1000, ge=1, le=10_000)
    #: row cap for deterministic analytics (raw rows go to evidence, never to an LLM)
    max_rows_analytics: int = Field(default=10_000, ge=1, le=10_000)
    timeout_s: int = Field(default=60, ge=1, le=600)
    max_window_days: int = Field(default=31, ge=1)
    max_queries_per_intent: int = Field(default=30, ge=1)
    max_queries_per_mission: int = Field(default=500, ge=1)
    sample_size: int = Field(default=20, ge=1, le=200)


_FORBIDDEN_PATTERNS = {"", "*", "_all", "*:*", "*,-*"}
_SOURCE_NAME = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")


def _clean_patterns(value: list[str]) -> list[str]:
    cleaned = [p.strip() for p in value]
    for pattern in cleaned:
        if pattern in _FORBIDDEN_PATTERNS:
            raise ValueError(f"index pattern {pattern!r} is too broad for a scope")
        if any(ch in pattern for ch in ' ,"<>|\\/?#'):
            raise ValueError(f"index pattern {pattern!r} contains illegal characters")
        if pattern.startswith("-"):
            raise ValueError("exclusion patterns are not allowed in a scope")
    return cleaned


#: Index-name prefixes of SIEM alert indices. Alert documents are copies of the events that fired
#: a rule (same ``event.dataset``, ``host.name``, ``process.*``), so a query over event indices
#: must not read them too: every such event would be counted twice.
ALERT_INDEX_PREFIXES: tuple[str, ...] = (".alerts-", ".internal.alerts-", ".siem-signals-")


def is_alert_index(pattern: str, prefixes: tuple[str, ...] = ALERT_INDEX_PREFIXES) -> bool:
    """Is ``pattern`` (``index`` or ``cluster:index``) a SIEM alert index pattern?"""
    index = pattern.strip().rpartition(":")[2].lstrip("-")
    return index.startswith(prefixes)


class Scope(BaseModel):
    """Operation scope / ROE as code. Everything outside is rejected by the guard."""

    index_patterns: list[str] = Field(min_length=1)
    sensors: list[str] = Field(default_factory=list)
    segments: list[str] = Field(default_factory=list)
    time_from: datetime
    time_to: datetime
    allowed_actions: list[str] = Field(default_factory=list)
    limits: Limits = Field(default_factory=Limits)
    #: rolling window (ADR-020): when set, the operation always covers the last N days and
    #: ``time_from`` / ``time_to`` are recomputed every time the operation is loaded
    window_days: int | None = Field(default=None, ge=1, le=3650)

    #: index patterns of the NON-primary sources (source name -> patterns); the primary
    #: source's patterns are ``index_patterns``. Operations stored before multi-source support
    #: have none, which is exactly "only the primary source" (ADR-013).
    sources: dict[str, list[str]] = Field(default_factory=dict)

    @field_validator("index_patterns")
    @classmethod
    def _patterns(cls, value: list[str]) -> list[str]:
        return _clean_patterns(value)

    @field_validator("sources")
    @classmethod
    def _source_patterns(cls, value: dict[str, list[str]]) -> dict[str, list[str]]:
        out: dict[str, list[str]] = {}
        for name, patterns in value.items():
            if not _SOURCE_NAME.match(name):
                raise ValueError(f"source name {name!r} must match {_SOURCE_NAME.pattern}")
            if not patterns:
                raise ValueError(f"source {name!r} lists no index patterns")
            out[name] = _clean_patterns(patterns)
        return out

    def patterns_for(self, source: str | None, primary: str | None = None) -> list[str]:
        """Index patterns allowed on ``source``. ``None`` (or ``source == primary``) is the
        primary source; a source the scope does not list has no patterns, so everything on it
        is out of scope."""
        if source is None or source == primary:
            return self.index_patterns
        return self.sources.get(source, [])

    def event_patterns_for(self, source: str | None, primary: str | None = None) -> list[str]:
        """``patterns_for`` without alert indices: where event queries default to reading."""
        return [p for p in self.patterns_for(source, primary) if not is_alert_index(p)]

    def alert_patterns_for(self, source: str | None, primary: str | None = None) -> list[str]:
        """The alert-index patterns of ``patterns_for`` (usable only when named explicitly)."""
        return [p for p in self.patterns_for(source, primary) if is_alert_index(p)]

    def source_names(self, primary: str) -> list[str]:
        """Sources the scope covers, primary first."""
        return [primary, *(s for s in self.sources if s != primary)]

    @model_validator(mode="after")
    def _window(self) -> Scope:
        if self.time_from.tzinfo is None or self.time_to.tzinfo is None:
            raise ValueError("scope time window must be timezone-aware")
        if self.time_from >= self.time_to:
            raise ValueError("scope time_from must be before time_to")
        return self


class TimeRange(BaseModel):
    model_config = ConfigDict(frozen=True)

    start: datetime
    end: datetime

    @model_validator(mode="after")
    def _check(self) -> TimeRange:
        if self.start.tzinfo is None or self.end.tzinfo is None:
            raise ValueError("time range must be timezone-aware")
        if self.start >= self.end:
            raise ValueError("time range start must be before end")
        return self

    @property
    def width(self) -> timedelta:
        return self.end - self.start

    def intersect(self, other: TimeRange) -> TimeRange | None:
        """The common part of two ranges; ``None`` when they do not overlap."""
        start, end = max(self.start, other.start), min(self.end, other.end)
        return TimeRange(start=start, end=end) if start < end else None


class OperationArchivedError(Exception):
    """A write was attempted on an archived (read-only) operation. ``code`` is machine-readable:
    the API returns it next to the text (HTTP 409)."""

    code = "operation_archived"

    def __init__(self, name: str) -> None:
        super().__init__(
            f"operation {name!r} is archived and read-only; unarchive it to work in it again"
        )
        self.operation = name


class Operation(BaseModel):
    id: uuid.UUID
    name: str
    phase: Phase = Phase.PREPARE
    classification: str
    team: str | None = None
    environment: str = "default"
    scope: Scope
    created_at: datetime | None = None
    #: archived = put away and read-only; ``None`` = active (reversible, see services.operations)
    archived_at: datetime | None = None
    archived_by: str | None = None
    archive_reason: str | None = None

    @property
    def archived(self) -> bool:
        return self.archived_at is not None

    def require_writable(self) -> None:
        """The one check every write path of an operation makes. Reading is never blocked."""
        if self.archived:
            raise OperationArchivedError(self.name)


class QueryContext(BaseModel):
    """Everything the guard needs to decide whether a query may run."""

    operation: Operation
    actor: Actor
    mission_id: uuid.UUID | None = None
    intent_id: uuid.UUID | None = None
    #: the mission's own time window (narrower than the operation's); the guard intersects
    #: every query's range with it, so no tool or model can look outside it
    window: TimeRange | None = None

    def effective_window(self, requested: TimeRange | None = None) -> TimeRange | None:
        """Range a query actually covers: the requested one (default: the operation's window)
        cut to the mission window. ``None`` means the request lies wholly outside the mission
        window (the guard rejects it)."""
        scope = self.operation.scope
        base = requested or TimeRange(start=scope.time_from, end=scope.time_to)
        return base if self.window is None else base.intersect(self.window)
