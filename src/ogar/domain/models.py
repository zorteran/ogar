"""Core domain models shared by every layer (no I/O here)."""

from __future__ import annotations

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


class Scope(BaseModel):
    """Operation scope / ROE as code. Everything outside is rejected by the guard."""

    index_patterns: list[str] = Field(min_length=1)
    sensors: list[str] = Field(default_factory=list)
    segments: list[str] = Field(default_factory=list)
    time_from: datetime
    time_to: datetime
    allowed_actions: list[str] = Field(default_factory=list)
    limits: Limits = Field(default_factory=Limits)

    @field_validator("index_patterns")
    @classmethod
    def _patterns(cls, value: list[str]) -> list[str]:
        cleaned = [p.strip() for p in value]
        for pattern in cleaned:
            if pattern in _FORBIDDEN_PATTERNS:
                raise ValueError(f"index pattern {pattern!r} is too broad for a scope")
            if any(ch in pattern for ch in ' ,"<>|\\/?#'):
                raise ValueError(f"index pattern {pattern!r} contains illegal characters")
            if pattern.startswith("-"):
                raise ValueError("exclusion patterns are not allowed in a scope")
        return cleaned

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


class Operation(BaseModel):
    id: uuid.UUID
    name: str
    phase: Phase = Phase.PREPARE
    classification: str
    team: str | None = None
    environment: str = "default"
    scope: Scope


class QueryContext(BaseModel):
    """Everything the guard needs to decide whether a query may run."""

    operation: Operation
    actor: Actor
    mission_id: uuid.UUID | None = None
    intent_id: uuid.UUID | None = None
