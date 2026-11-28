"""Rendering of matched facts for agents, and the generic tool wrapper that appends them."""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import replace
from typing import Any

from ogar.agents.loop import Tool
from ogar.knowledge.models import AssetView, HostMention, MatchedFact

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


ADDRESS_MAP_HEADER = "ADDRESS MAP (from the asset inventory): "
MAX_ADDRESS_MAP_ENTRIES = 12
DC_MARK = "[domain controller]"


def render_address_map(mentions: Iterable[HostMention]) -> str:
    """One line mapping the addresses a text mentions to the hosts that own them, and marking
    domain controllers named in it; an empty string when there is nothing to say."""
    entries: list[str] = []
    mapped = {m.name for m in mentions if m.address}
    seen: set[str] = set()
    for m in mentions:
        mark = f" {DC_MARK}" if m.domain_controller else ""
        if m.address:
            entry = f"{m.address} = {m.name}{mark}"
        elif m.name in mapped:
            continue  # already shown through its address
        else:
            entry = f"{m.name}{mark}"
        if entry not in seen:
            seen.add(entry)
            entries.append(entry)
    return ADDRESS_MAP_HEADER + "; ".join(entries[:MAX_ADDRESS_MAP_ENTRIES]) if entries else ""


AddressLookup = Callable[[str], Awaitable[list[HostMention]]]


def _after_head(text: str, block: str) -> str:
    # right after the head line, not at the end: the agent loop cuts long results from the
    # tail, and a fact that silently drops off exactly when there is much data is no fact
    head, sep, rest = text.partition("\n")
    return f"{head}\n\n{block}\n\n{rest}" if sep else f"{text}\n\n{block}"


def with_address_map(tool: Tool, lookup: AddressLookup) -> Tool:
    """Return ``tool`` with an ADDRESS MAP line (which known host owns each address in the text,
    which named hosts are domain controllers) inserted after its head line. Apply it AFTER
    ``with_known_assets`` so the map comes first. A failing lookup never breaks the tool."""
    inner = tool.handler

    async def handler(args: Any) -> str:
        text = await inner(args)
        try:
            block = render_address_map(await lookup(text))
        except Exception:
            log.warning("address-map lookup failed for tool %s", tool.name, exc_info=True)
            return text
        return _after_head(text, block) if block else text

    return replace(tool, handler=handler)


_OS_FAMILIES = ("windows", "linux", "macos", "ubuntu", "debian", "centos", "red hat", "freebsd")
HOST_TABLE_HEADER = "HOSTS (from the asset inventory):"
MAX_TABLE_HOSTS = 40
MAX_TABLE_CHARS = 2500
MAX_TABLE_IPS = 3


def _os_family(os: str | None) -> str:
    low = (os or "").lower()
    for family in _OS_FAMILIES:
        if family in low:
            return {"ubuntu": "linux", "debian": "linux", "centos": "linux"}.get(family, family)
    return ""


def render_host_table(
    assets: Iterable[AssetView],
    *,
    max_hosts: int = MAX_TABLE_HOSTS,
    max_chars: int = MAX_TABLE_CHARS,
) -> str:
    """Compact host table for planning agents: name, addresses, OS family, domain-controller
    mark. Above ``max_hosts`` hosts only the domain controllers and the host count."""
    hosts = sorted((a for a in assets if a.kind == "host"), key=lambda a: a.key)
    if not hosts:
        return ""

    def line(a: AssetView) -> str:
        parts = [a.key, ",".join(a.ips[:MAX_TABLE_IPS]), _os_family(a.os)]
        mark = f" {DC_MARK}" if a.domain_controller else ""
        return "  " + " | ".join(p for p in parts if p) + mark

    if len(hosts) > max_hosts:
        shown = [a for a in hosts if a.domain_controller]
        head = f"{HOST_TABLE_HEADER} {len(hosts)} hosts; domain controllers only:"
        if not shown:
            return f"{HOST_TABLE_HEADER} {len(hosts)} hosts (list not shown)"
    else:
        shown = hosts
        head = HOST_TABLE_HEADER
    lines = [head]
    size = len(head)
    for a in shown:
        text = line(a)
        if size + len(text) + 1 > max_chars:
            lines.append(f"  ... and {len(shown) - (len(lines) - 1)} more")
            break
        lines.append(text)
        size += len(text) + 1
    return "\n".join(lines)


async def host_table_block(knowledge: Any, environment: str) -> str:
    """The host table of an environment, or an empty string; a failing lookup never breaks the
    agent that asked."""
    try:
        return render_host_table(await knowledge.list_assets(environment, kind="host", limit=5000))
    except Exception:
        log.warning("host table lookup failed", exc_info=True)
        return ""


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
        return _after_head(text, block)

    return replace(tool, handler=handler)
