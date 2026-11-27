"""Deterministic playbook selection: code decides what a worker is shown, never the LLM."""

from __future__ import annotations

from collections.abc import Iterable
from fnmatch import fnmatchcase

from ogar.playbooks.models import Playbook

EXACT, PARENT = 0, 1


def technique_tier(
    playbook_techniques: Iterable[str], hypothesis_techniques: Iterable[str]
) -> int | None:
    """0 when a technique is shared exactly, 1 when one is the parent of the other, else None."""
    best: int | None = None
    wanted = [t.strip().upper() for t in hypothesis_techniques]
    for mine in playbook_techniques:
        for theirs in wanted:
            if mine == theirs:
                return EXACT
            if theirs.startswith(mine + ".") or mine.startswith(theirs + "."):
                best = PARENT
    return best


def matching_datasets(patterns: Iterable[str], datasets: Iterable[str]) -> list[str]:
    """Available datasets matched by any pattern (fnmatch globs, case-insensitive)."""
    pats = [p.lower() for p in patterns]
    return sorted(
        {d for d in datasets if any(fnmatchcase(d.lower(), p) for p in pats)}, key=str.lower
    )


def select(
    playbooks: Iterable[Playbook],
    technique_ids: Iterable[str],
    datasets_available: Iterable[str],
    profile: str,
    limit: int,
) -> list[Playbook]:
    """Playbooks that fit a hypothesis, best first.

    A playbook matches when (a) one of its techniques equals a hypothesis technique or is its
    parent (or the other way round), (b) one of its dataset patterns matches an available
    dataset, and (c) its profile is ``any`` or the intent's profile. Ranking: exact technique
    before parent, then more matched datasets, then name.
    """
    datasets = list(datasets_available)
    ranked: list[tuple[int, int, str, Playbook]] = []
    for pb in playbooks:
        if pb.profile not in ("any", profile):
            continue
        tier = technique_tier(pb.techniques, technique_ids)
        if tier is None:
            continue
        matched = matching_datasets(pb.datasets, datasets)
        if not matched:
            continue
        ranked.append((tier, -len(matched), pb.name, pb))
    ranked.sort(key=lambda r: r[:3])
    return [r[3] for r in ranked[: max(limit, 0)]]
