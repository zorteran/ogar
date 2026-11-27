"""Typed hunt playbooks: parsed frontmatter, body and the ``find_events`` query blocks."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

from ogar.agents.worker_tools import EventsArgs

#: hard limits enforced by the loader (a playbook over a limit is rejected, never truncated)
MAX_BODY_CHARS = 2200
MAX_QUERY_BLOCKS = 4
MAX_NAME_CHARS = 64
MAX_DESCRIPTION_CHARS = 300

Origin = Literal["bundled", "user"]
Profile = Literal["host", "network", "any"]


class TextPart(BaseModel):
    """Prose of the body, verbatim."""

    text: str


class QueryPart(BaseModel):
    """One ``find_events`` block: the raw JSON object and its validated arguments."""

    raw: dict[str, object]
    args: EventsArgs


class Playbook(BaseModel):
    name: str
    description: str
    techniques: list[str]
    datasets: list[str]
    profile: Profile
    #: the markdown body as written (limits are checked against it)
    body: str
    #: the body split into prose and query blocks, in order
    parts: list[TextPart | QueryPart] = Field(default_factory=list)
    origin: Origin = "bundled"
    path: Path | None = None

    @property
    def queries(self) -> list[QueryPart]:
        return [p for p in self.parts if isinstance(p, QueryPart)]


class PlaybookError(ValueError):
    """A playbook that breaks a format rule. ``str()`` names the file and the rule."""

    def __init__(self, path: Path | str, message: str) -> None:
        super().__init__(f"{path}: {message}")
        self.path = str(path)
        self.message = message
