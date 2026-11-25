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
    duration_s: float
    median_interval_s: float
    mean_interval_s: float
    jitter_cv: float  # stdev/mean of intervals; 0 = perfectly regular
    mad_ratio: float  # median absolute deviation / median interval
    score: float  # 0..1, higher = more beacon-like


def beacon_stats(
    events: list[tuple[Any, str, str, int | None]], *, min_connections: int = 8, top: int = 15
) -> list[BeaconCandidate]:
    """Score (source, destination, port) triples by how regular their connection timing is.

    Score = regularity x persistence: regularity is ``1 - MAD/median`` of the inter-arrival
    times (robust to a few missed check-ins), persistence saturates at 30 connections.
    """
    groups: dict[tuple[str, str, int | None], list[float]] = defaultdict(list)
    for ts, src, dst, port in events:
        parsed = parse_ts(ts)
        if parsed is not None and src and dst:
            groups[(src, dst, port)].append(parsed.timestamp())
    out: list[BeaconCandidate] = []
    for (src, dst, port), stamps in groups.items():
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
