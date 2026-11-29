"""Deterministic analytic primitives. The LLM interprets these numbers; it never computes them."""

from __future__ import annotations

import itertools
import math
import statistics
from collections import Counter, defaultdict
from datetime import datetime
from typing import Any

from pydantic import BaseModel


def parse_ts(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value
    if isinstance(value, str):
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    return None


# ------------------------------------------------------------------ beaconing


class BeaconCandidate(BaseModel):
    source: str
    destination: str
    port: int | None
    connections: int
    #: raw rows in the group; greater than ``connections`` when connect/logon rows were paired
    #: with disconnect/logoff rows and ``connections`` is the session count
    events: int = 0
    duration_s: float
    median_interval_s: float
    mean_interval_s: float
    jitter_cv: float  # stdev/mean of intervals; 0 = perfectly regular
    mad_ratio: float  # median absolute deviation / median interval
    score: float  # 0..1, higher = more beacon-like


_START_CODES = frozenset({"4624", "4625"})
_END_CODES = frozenset({"4634", "4647"})
_END_WORDS = ("disconnect", "logoff", "log off", "logged off", "session end")
_START_WORDS = ("connect", "logon", "log on", "logged in", "attempt", "session start")


def event_role(action: Any, code: Any) -> str:
    """``start`` or ``end`` of a session, or ``event`` when the row is one observation.

    Windows logon (4624, 4625) and logoff (4634, 4647), and an action whose words say
    connect/attempt or disconnect/logoff. Anything else, including a Zeek connection state,
    stays one event: those datasets already store one row per connection.
    """
    code_n = "" if code is None else str(code).strip()
    if code_n.endswith(".0"):
        code_n = code_n[:-2]
    if code_n in _START_CODES:
        return "start"
    if code_n in _END_CODES:
        return "end"
    text = "" if action is None else str(action).lower().replace("_", " ").replace("-", " ")
    if any(word in text for word in _END_WORDS):
        return "end"
    if any(word in text for word in _START_WORDS):
        return "start"
    return "event"


def _session_times(points: list[tuple[float, str]]) -> tuple[list[float], int]:
    """Timestamps that define the cadence, and the raw row count.

    When the group has both session starts and ends, a session is a start (an end only
    closes it). Intervals are then between sessions, not between the two rows of one session.
    """
    roles = {role for _, role in points}
    if "start" in roles and "end" in roles:
        return [ts for ts, role in points if role != "end"], len(points)
    return [ts for ts, _ in points], len(points)


def beacon_stats(
    events: list[tuple[Any, ...]], *, min_connections: int = 8, top: int = 15
) -> list[BeaconCandidate]:
    """Score (source, destination, port) triples by how regular their connection timing is.

    Score = regularity x persistence: regularity is ``1 - MAD/median`` of the inter-arrival
    times (robust to a few missed check-ins), persistence saturates at 30 connections.
    A fifth tuple element ``start`` or ``end`` pairs a connect/logon with its disconnect/logoff
    so the count and the interval are about sessions, not about both rows of one session.
    """
    groups: dict[tuple[str, str, int | None], list[tuple[float, str]]] = defaultdict(list)
    for item in events:
        ts, src, dst, port = item[0], str(item[1]), str(item[2]), item[3]
        role = str(item[4]) if len(item) > 4 else "event"
        parsed = parse_ts(ts)
        if parsed is not None and src and dst:
            groups[(src, dst, None if port is None else int(port))].append(
                (parsed.timestamp(), role)
            )
    out: list[BeaconCandidate] = []
    for (src, dst, port), points in groups.items():
        stamps, raw = _session_times(points)
        if len(stamps) < min_connections:
            continue
        stamps.sort()
        intervals = [b - a for a, b in itertools.pairwise(stamps) if b - a > 0]
        if len(intervals) < min_connections - 1:
            continue
        median = statistics.median(intervals)
        mean = statistics.fmean(intervals)
        stdev = statistics.pstdev(intervals)
        mad = statistics.median(abs(i - median) for i in intervals)
        mad_ratio = mad / median if median else 1.0
        regularity = max(0.0, 1.0 - mad_ratio)
        persistence = min(1.0, len(stamps) / 30)
        out.append(
            BeaconCandidate(
                source=src,
                destination=dst,
                port=port,
                connections=len(stamps),
                events=raw,
                duration_s=round(stamps[-1] - stamps[0], 1),
                median_interval_s=round(median, 2),
                mean_interval_s=round(mean, 2),
                jitter_cv=round(stdev / mean, 3) if mean else 0.0,
                mad_ratio=round(mad_ratio, 3),
                score=round(regularity * persistence, 3),
            )
        )
    out.sort(key=lambda c: (-c.score, -c.connections))
    return out[:top]


def beacon_count(candidate: BeaconCandidate) -> str:
    """The count the model should read: sessions when rows were paired, otherwise connections."""
    if candidate.events not in (0, candidate.connections):
        return f"sessions={candidate.connections} events={candidate.events}"
    return f"conns={candidate.connections}"


def beacon_head(n_events: int, found: list[BeaconCandidate]) -> str:
    if any(c.events not in (0, c.connections) for c in found):
        return (
            f"events analysed: {n_events} | counts below are sessions "
            "(a connect or logon paired with its disconnect or logoff), not events"
        )
    return f"connections analysed: {n_events}"


# ------------------------------------------------------------------ DNS


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values())


class DnsDomainStats(BaseModel):
    domain: str
    queries: int
    unique_names: int
    avg_subdomain_len: float
    max_label_len: int
    avg_entropy: float
    score: float  # 0..1, higher = more tunnelling-like
    examples: list[str] = []


def _registered(name: str) -> tuple[str, str]:
    """Naive split: last two labels are the domain (no public-suffix list offline)."""
    labels = name.rstrip(".").lower().split(".")
    if len(labels) <= 2:
        return ".".join(labels), ""
    return ".".join(labels[-2:]), ".".join(labels[:-2])


def dns_stats(
    names: list[tuple[str, int, str | None]], *, min_queries: int = 10, top: int = 15
) -> list[DnsDomainStats]:
    """Per registered domain: volume, unique names, subdomain length and entropy.

    ``names`` is ``(query name, count, registered_domain or None)``. Tunnelling shows up as
    many unique, long, high-entropy subdomains under one domain.
    """
    per: dict[str, list[tuple[str, int]]] = defaultdict(list)
    for name, count, registered in names:
        if not name:
            continue
        domain, sub = _registered(name)
        if registered and name.lower().endswith(registered.lower()):
            domain = registered.lower()
            sub = name.lower()[: -len(domain)].rstrip(".")
        per[domain].append((sub, int(count)))
    out: list[DnsDomainStats] = []
    for domain, subs in per.items():
        queries = sum(c for _, c in subs)
        if queries < min_queries:
            continue
        nonempty = [s for s, _ in subs if s]
        unique = len(set(nonempty))
        avg_len = statistics.fmean(len(s) for s in nonempty) if nonempty else 0.0
        max_label = max((len(label) for s in nonempty for label in s.split(".")), default=0)
        entropy = statistics.fmean(shannon_entropy(s) for s in nonempty) if nonempty else 0.0
        uniqueness = unique / queries if queries else 0.0
        score = (
            min(1.0, avg_len / 40) * 0.4
            + min(1.0, entropy / 4.5) * 0.3
            + min(1.0, uniqueness) * 0.2
            + min(1.0, unique / 50) * 0.1
        )
        out.append(
            DnsDomainStats(
                domain=domain,
                queries=queries,
                unique_names=unique,
                avg_subdomain_len=round(avg_len, 1),
                max_label_len=max_label,
                avg_entropy=round(entropy, 2),
                score=round(score, 3),
                examples=[f"{s[:70]}.{domain}" for s in sorted(set(nonempty), key=len)[-2:]],
            )
        )
    out.sort(key=lambda d: (-d.score, -d.queries))
    return out[:top]
