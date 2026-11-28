"""The first sieve of the alert queue (ADR-026): a deterministic disposition and score per group.

Pure code, no model. A disposition says why the queue should NOT spend a model run on a group by
itself (``emulation``, ``known_incident``, ``expected``, ``recurring``) or that it should
(``to_triage``). It is not a verdict: the group stays ``new``, nothing is hidden, and a human can
triage any group whatever its disposition. The score orders the groups that do get a run.

The lookups the rules need (emulation runs, incidents with a verdict, explaining facts) are done
by the caller; this module only decides, so every rule is testable on its own.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from ogar.graphs.kinds import AlertGroup, Disposition, Pretriage, PretriageReason

#: score weights, in one place (documented in ADR-026)
SEVERITY_WEIGHT: dict[str, int] = {"critical": 100, "high": 70, "medium": 40, "low": 15}
UNKNOWN_SEVERITY_WEIGHT = 25
#: the highest weight among the tactics of the rule's techniques counts once
TACTIC_WEIGHT: dict[str, int] = {
    "credential-access": 20,
    "lateral-movement": 20,
    "persistence": 20,
    "privilege-escalation": 20,
    "defense-evasion": 20,
    "stealth": 20,  # the name newer ATT&CK releases give to defense evasion
    "command-and-control": 20,
    "exfiltration": 20,
    "impact": 20,
    "execution": 10,
    "initial-access": 10,
    "collection": 10,
    "discovery": 0,
    "reconnaissance": 0,
    "resource-development": 0,
}
#: a young group with few alerts: new behaviour, not background
NOVELTY_BONUS = 15
NOVELTY_WINDOW = timedelta(hours=24)
NOVELTY_MAX_COUNT = 5
#: a group that keeps firing is background noise
RECURRING_PENALTY = 30


def severity_weight(severity: str) -> int:
    return SEVERITY_WEIGHT.get(severity, UNKNOWN_SEVERITY_WEIGHT)


def tactic_weight(tactics: Iterable[str]) -> int:
    return max((TACTIC_WEIGHT.get(t, 0) for t in tactics), default=0)


def technique_weight(technique: str, tactics_of: Mapping[str, list[str]]) -> int:
    return tactic_weight(tactics_of.get(technique, []))


def is_recurring(group: AlertGroup, *, min_count: int, min_hours: int) -> bool:
    """Background noise: many alerts, spread over many distinct hours. ``hours_active`` unknown
    (the SIEM could not tell) never counts as recurring."""
    return (
        group.hours_active is not None
        and group.count >= min_count
        and group.hours_active >= min_hours
    )


def is_novel(group: AlertGroup, now: datetime) -> bool:
    first = _when(group.first_seen)
    return first is not None and now - first <= NOVELTY_WINDOW and group.count <= NOVELTY_MAX_COUNT


def _when(value: str) -> datetime | None:
    try:
        ts = datetime.fromisoformat(value)
    except ValueError:
        return None
    return ts if ts.tzinfo else ts.replace(tzinfo=UTC)


@dataclass
class Evidence:
    """What the caller looked up for one group; ``None`` / empty = the rule does not apply."""

    emulation: PretriageReason | None = None
    known_incident: PretriageReason | None = None
    expected: PretriageReason | None = None
    #: tactics (local STIX) of each of the rule's techniques
    tactics_of: Mapping[str, list[str]] = field(default_factory=dict)


def score_parts(
    group: AlertGroup, tactics_of: Mapping[str, list[str]], now: datetime, *, recurring: bool
) -> list[tuple[str, int, str, dict[str, str]]]:
    """``(code, points, text, params)`` per component of the score, in the order they are added."""
    sev = severity_weight(group.severity)
    parts = [
        (
            "severity",
            sev,
            f"severity {group.severity}: {sev}",
            {"severity": group.severity, "points": str(sev)},
        )
    ]
    best_tactic, best = "", 0
    for technique in group.technique_ids:
        for tactic in tactics_of.get(technique, []):
            if TACTIC_WEIGHT.get(tactic, 0) > best:
                best_tactic, best = tactic, TACTIC_WEIGHT[tactic]
    if best:
        parts.append(
            (
                "tactic",
                best,
                f"tactic {best_tactic}: +{best}",
                {"tactic": best_tactic, "points": str(best)},
            )
        )
    if is_novel(group, now):
        parts.append(
            (
                "novelty",
                NOVELTY_BONUS,
                f"first seen within 24 h with at most {NOVELTY_MAX_COUNT} alerts: +{NOVELTY_BONUS}",
                {"points": str(NOVELTY_BONUS)},
            )
        )
    if recurring:
        parts.append(
            (
                "recurring",
                -RECURRING_PENALTY,
                f"recurring: -{RECURRING_PENALTY}",
                {"points": str(RECURRING_PENALTY)},
            )
        )
    return parts


def score(
    group: AlertGroup, tactics_of: Mapping[str, list[str]], now: datetime, *, recurring: bool
) -> int:
    return sum(p[1] for p in score_parts(group, tactics_of, now, recurring=recurring))


def classify(
    group: AlertGroup,
    evidence: Evidence,
    now: datetime,
    *,
    recurring_min_count: int,
    recurring_min_hours: int,
) -> Pretriage:
    """The first rule that matches wins: emulation, known_incident, expected, recurring,
    to_triage (see :data:`ogar.graphs.kinds.DISPOSITIONS`)."""
    recurring = is_recurring(group, min_count=recurring_min_count, min_hours=recurring_min_hours)
    total = score(group, evidence.tactics_of, now, recurring=recurring)
    disposition: Disposition
    reasons: list[PretriageReason]
    if evidence.emulation is not None:
        disposition, reasons = "emulation", [evidence.emulation]
    elif evidence.known_incident is not None:
        disposition, reasons = "known_incident", [evidence.known_incident]
    elif evidence.expected is not None:
        disposition, reasons = "expected", [evidence.expected]
    elif recurring:
        disposition = "recurring"
        reasons = [
            PretriageReason(
                code="recurring",
                text=(
                    f"{group.count} alerts in {group.hours_active} distinct hours "
                    f"(thresholds: {recurring_min_count} alerts, {recurring_min_hours} hours): "
                    "background of this host"
                ),
                params={
                    "count": str(group.count),
                    "hours": str(group.hours_active),
                    "min_count": str(recurring_min_count),
                    "min_hours": str(recurring_min_hours),
                },
            )
        ]
    else:
        disposition = "to_triage"
        reasons = [
            PretriageReason(code=c, text=text, params=params)
            for c, _, text, params in score_parts(group, evidence.tactics_of, now, recurring=False)
        ]
    return Pretriage(
        disposition=disposition, score=total, reasons=reasons, computed_at=now.isoformat()
    )
