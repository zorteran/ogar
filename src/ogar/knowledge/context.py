"""Rendering of matched facts for agents, and the generic tool wrapper that appends them."""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import replace
from typing import Any

from ogar.agents.loop import Tool
from ogar.knowledge.models import MatchedFact

log = logging.getLogger("ogar.knowledge")

HEADER = (
    "KNOWN ASSETS (analyst-supplied context; verify against the data, "
    "it does not make activity benign by itself):"
)


def _quote(text: str) -> str:
    return '"' + " ".join(text.split()).replace('"', "'") + '"'


def render_known_assets(matches: Iterable[MatchedFact]) -> str:
    """The KNOWN ASSETS block, or an empty string when nothing matched."""
    lines = []
    for m in matches:
        expected = f" [expected: {_quote(m.expected_behaviour)}]" if m.expected_behaviour else ""
        lines.append(
            f"  {m.entity} = {m.role} - {_quote(m.statement)}{expected} "
            f"({m.author}, {m.created_at.date().isoformat()}, fact {m.fact_id})"
        )
    return HEADER + "\n" + "\n".join(lines) if lines else ""


Lookup = Callable[[str], Awaitable[list[MatchedFact]]]


def with_known_assets(tool: Tool, lookup: Lookup) -> Tool:
    """Return ``tool`` with a KNOWN ASSETS block appended to its text result when ``lookup``
    finds facts for what the text mentions. A failing lookup never breaks the tool."""
    inner = tool.handler

    async def handler(args: Any) -> str:
        text = await inner(args)
        try:
            block = render_known_assets(await lookup(text))
        except Exception:
            log.warning("known-assets lookup failed for tool %s", tool.name, exc_info=True)
            return text
        if not block:
            return text
        # right after the head line, not at the end: the agent loop cuts long results from the
        # tail, and a fact that silently drops off exactly when there is much data is no fact
        head, sep, rest = text.partition("\n")
        return f"{head}\n\n{block}\n\n{rest}" if sep else f"{text}\n\n{block}"

    return replace(tool, handler=handler)
