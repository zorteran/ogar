"""Which hosts a hypothesis's queries actually constrained ``host.name`` to (ADR-030).

A query with no ``host.name`` comparison searched the whole scope. ``KEEP host.name`` and
``STATS ... BY host.name`` are projections, not filters. A comparison the program cannot turn
into a set of hosts (a negation, ``LIKE``, an unquoted value) is reported as unparsed: the
verdict must not treat that query as a search of the whole population.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ogar.graphs.kinds import normalise_host

_FILTER = re.compile(
    r"""(?P<neg>\bnot\s+)?(?:to_lower\s*\(\s*)?\bhost\.name\s*\)?\s*"""
    r"""(?P<op>==|!=|=|:|like|rlike|in)\s*"""
    r"""(?P<body>\([^)]*\)|"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')""",
    re.IGNORECASE,
)
_QUOTED = re.compile(r"""["']([^"']+)["']""")


@dataclass(frozen=True)
class HostSearch:
    """``hosts is None`` means at least one query did not constrain ``host.name``.

    ``empty`` means the hypothesis has no successful query. ``unparsed`` means a query does
    constrain ``host.name`` but not to a set of literal hosts the program could read.
    """

    hosts: frozenset[str] | None = None
    unparsed: bool = False
    empty: bool = False


def host_constraint(query: str) -> frozenset[str] | None:
    """Hosts one query limits ``host.name`` to.

    ``None`` means the query does not limit it. Raises ``ValueError`` when it limits it in a
    form that is not a set of literal host names.
    """
    found: set[str] = set()
    saw = False
    for match in _FILTER.finditer(query):
        saw = True
        op = match.group("op").lower()
        if match.group("neg") or op in ("!=", "like", "rlike"):
            raise ValueError(match.group(0))
        body = match.group("body")
        quoted = _QUOTED.findall(body)
        if not quoted:
            raise ValueError(match.group(0))
        found.update(normalise_host(name) for name in quoted if name.strip())
    if saw:
        return frozenset(found)
    return None


def combine_host_search(queries: list[str]) -> HostSearch:
    """Union of the host constraints. One unconstrained query covers the whole scope."""
    if not queries:
        return HostSearch(empty=True)
    found: set[str] = set()
    for query in queries:
        try:
            hosts = host_constraint(query)
        except ValueError:
            return HostSearch(unparsed=True)
        if hosts is None:
            return HostSearch(hosts=None)
        found.update(hosts)
    return HostSearch(hosts=frozenset(found))


def searched_sentence(found: HostSearch) -> str:
    """One sentence the verdict stores, computed by the program."""
    if found.empty:
        return "Searched hosts: no successful query on this hypothesis."
    if found.unparsed:
        return "Searched hosts: a query constrains host.name in a form the program did not read."
    if found.hosts is None:
        return "Searched hosts: no host.name constraint (the whole scope)."
    if not found.hosts:
        return "Searched hosts: host.name was constrained to no host."
    return "Searched hosts: " + ", ".join(sorted(found.hosts)) + "."
