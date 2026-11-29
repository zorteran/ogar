"""Quality gates for a detection candidate. Code checks, recorded on ``Validation``.

Four gates, all decided here:

* overlap with enabled rules and detection-engine alert groups already stored for the
  operation (discovery and alert sync). A hit is a note, not a rejection: the rule can
  still be worth having, but the candidate says the coverage exists.
* description against the query: a filename, export ordinal or quoted value the description
  names has to appear in the query, and a description that joins two signal families has to
  constrain each of them.
* evasion variants are a required field on the spec (the schema rejects an empty list).
* ES|QL alert dedup. On Elastic 9.3 a non-aggregating rule deduplicates only when the
  query requests ``_id``, ``_index`` and ``_version`` and the result still contains them.
  An aggregating query (``STATS``) does not use document identity; that is a note.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass

from ogar.guard.esql_inspect import EsqlInfo, EsqlSyntaxError, Token, inspect

_META = ("_id", "_index", "_version")

# Longest prefix first so ``process.parent.`` wins over nothing shorter that would mis-file it.
_FIELD_FAMILIES: tuple[tuple[str, str], ...] = (
    ("winlog.event_data.targetfilename", "file"),
    ("winlog.event_data.commandline", "process"),
    ("winlog.event_data.parentimage", "process"),
    ("winlog.event_data.targetusername", "account"),
    ("winlog.event_data.image", "process"),
    ("process.", "process"),
    ("file.", "file"),
    ("dll.", "file"),
    ("registry.", "registry"),
    ("destination.", "network"),
    ("source.ip", "network"),
    ("source.port", "network"),
    ("dns.", "network"),
    ("network.", "network"),
    ("url.", "network"),
    ("http.", "network"),
    ("tls.", "network"),
    ("user.", "account"),
)

_FAMILY_WORDS: dict[str, re.Pattern[str]] = {
    "process": re.compile(r"\b(process(?:es)?|executable|parent process)\b", re.IGNORECASE),
    "file": re.compile(r"\b(files?|dump|\.dmp|minidump)\b", re.IGNORECASE),
    "network": re.compile(
        r"\b(networks?|dns|beacons?|connections?|destinations?)\b", re.IGNORECASE
    ),
    "registry": re.compile(r"\bregistry\b", re.IGNORECASE),
    "account": re.compile(r"\b(accounts?|logons?|user names?)\b", re.IGNORECASE),
}
_JOINER = re.compile(
    r"\b(and|oraz|plus|together with|combined with|along with|as well as)\b", re.IGNORECASE
)
_FILENAME = re.compile(
    r"(?i)(?<![A-Za-z0-9_])"
    r"([A-Za-z0-9_-]{1,40}(?:\.[A-Za-z0-9_-]{1,16})*\.(?:exe|dll|dmp|ps1|bat|sys|js|vbs|scr))"
    r"(?![A-Za-z0-9_])"
)
_BARE_EXT = re.compile(r"(?i)(?<![A-Za-z0-9_])(\.(?:dmp|exe|dll|ps1))(?![A-Za-z0-9_])")
_EXPORT = re.compile(r"(?i)([A-Za-z0-9_.-]+\.dll\s*,\s*#\d+)")
_QUOTED = re.compile(r'"([^"\n]{3,60})"')
_EQL_FIELD = re.compile(r"([A-Za-z_][\w.]*)\s*(?:==|!=|>=|<=|>|<|:)")


@dataclass(frozen=True)
class RuleCover:
    name: str
    technique_ids: tuple[str, ...]


@dataclass(frozen=True)
class AlertCover:
    signature: str
    entity: str
    technique_ids: tuple[str, ...]
    count: int


def dedup_problems(query: str) -> list[str]:
    """What stops a non-aggregating ES|QL rule from deduplicating alerts. Empty when it can."""
    try:
        info = inspect(query)
    except EsqlSyntaxError:
        return []
    if any(cmd.name == "STATS" for cmd in info.commands):
        return []
    missing, stripped = _meta_state(info)
    problems: list[str] = []
    if missing:
        problems.append(
            "ES|QL rule does not request "
            + ", ".join(missing)
            + " on FROM. On Elastic 9.3 a non-aggregating rule then opens a new alert for the "
            "same document on every run. Write FROM <index> METADATA _id, _index, _version"
        )
    if stripped:
        problems.append(
            "ES|QL rule drops "
            + ", ".join(stripped)
            + " from the result (KEEP without them, DROP, RENAME or EVAL). "
            "Dedup needs those fields in the rows"
        )
    return problems


def dedup_note(query: str) -> str | None:
    """Aggregating rules do not deduplicate on the source document."""
    try:
        info = inspect(query)
    except EsqlSyntaxError:
        return None
    if any(cmd.name == "STATS" for cmd in info.commands):
        return (
            "aggregating ES|QL rule: document _id does not deduplicate alerts; "
            "each run can alert again on the same group"
        )
    return None


def description_problems(
    description: str,
    query: str,
    language: str,
    extra_fields: Iterable[str] = (),
) -> list[str]:
    """Literals and joined signal families the description claims and the query does not test."""
    problems: list[str] = []
    missing = _missing_literals(description, query)
    if missing:
        problems.append(
            "description names "
            + ", ".join(missing[:6])
            + " but the query does not; a signal named in the description has to be a condition"
        )
    if language == "suricata":
        return problems
    mentioned = _families(description)
    if len(mentioned) < 2 or _JOINER.search(description) is None:
        return problems
    constrained = {
        fam
        for fam in (_family_of(field) for field in _constrained(query, language, extra_fields))
        if fam is not None
    }
    absent = mentioned - constrained
    if not absent:
        return problems
    joined = " and ".join(sorted(mentioned))
    if constrained:
        held = " and ".join(sorted(constrained))
        problems.append(f"description joins {joined} signals, but the query constrains only {held}")
    else:
        problems.append(
            f"description joins {joined} signals, but the query constrains none of them"
        )
    return problems


def overlap(
    techniques: Iterable[str],
    entities: Iterable[str],
    rules: Iterable[RuleCover],
    alerts: Iterable[AlertCover],
) -> tuple[list[str], list[str]]:
    """``(checks, notes)``. A real overlap is a note; absence of stored coverage is a check."""
    tech = {item.upper() for item in techniques if item}
    ents = {item for item in entities if item}
    stored_rules = list(rules)
    stored_alerts = list(alerts)
    if not tech:
        return ["overlap: not checked, the candidate names no ATT&CK technique"], []
    if not stored_rules and not stored_alerts:
        return [
            "overlap: no enabled rules and no detection-engine alert groups are stored "
            "for this operation"
        ], []
    rule_hits = [
        rule
        for rule in stored_rules
        if _tech_hit(tech, {item.upper() for item in rule.technique_ids})
    ]
    alert_hits = [
        alert
        for alert in stored_alerts
        if _same_entity(alert.entity, ents)
        and _tech_hit(tech, {item.upper() for item in alert.technique_ids})
    ]
    if not rule_hits and not alert_hits:
        return [
            f"overlap: {len(stored_rules)} enabled rule(s) and {len(stored_alerts)} alert "
            "group(s) stored; none cover these techniques on the finding's entities"
        ], []
    notes: list[str] = []
    for rule in rule_hits[:5]:
        ids = ", ".join(sorted(_hit_ids(tech, rule.technique_ids)))
        notes.append(f'overlap: enabled rule "{rule.name}" already covers {ids}')
    for alert in alert_hits[:5]:
        notes.append(
            f'overlap: detection alert "{alert.signature}" already fired {alert.count} '
            f"time(s) on {alert.entity}"
        )
    extra = max(len(rule_hits) - 5, 0) + max(len(alert_hits) - 5, 0)
    if extra:
        notes.append(
            f"overlap: {len(rule_hits)} matching rule(s) and {len(alert_hits)} matching "
            "alert group(s); the note lists the first of each"
        )
    return ["overlap: existing coverage is listed in the notes"], notes


def _unquote(tok: Token) -> str:
    if tok.kind == "quoted_ident":
        return tok.text[1:-1].replace("``", "`")
    return tok.text


def _metadata_names(tokens: tuple[Token, ...]) -> set[str]:
    names: set[str] = set()
    seen = False
    for tok in tokens:
        if tok.kind == "ident" and tok.text.upper() == "METADATA":
            seen = True
            continue
        if not seen:
            continue
        if tok.kind == "op" and tok.text == ",":
            continue
        if tok.kind in ("ident", "quoted_ident"):
            name = _unquote(tok)
            if name.startswith("_"):
                names.add(name)
                continue
        break
    return names


def _names(tokens: tuple[Token, ...]) -> list[str]:
    out: list[str] = []
    for tok in tokens:
        if tok.kind in ("ident", "quoted_ident"):
            out.append(_unquote(tok))
    return out


def _meta_state(info: EsqlInfo) -> tuple[list[str], list[str]]:
    commands = info.commands
    source = commands[0]
    requested = _metadata_names(source.tokens) if source.name in ("FROM", "TS") else set()
    present = set(requested)
    stripped: set[str] = set()
    needed = set(_META)
    for cmd in commands:
        if cmd.name == "DROP":
            gone = _matched(present, _names(cmd.tokens))
            stripped |= gone
            present -= gone
        elif cmd.name == "KEEP":
            kept = present & _matched(needed | present, _names(cmd.tokens))
            if "*" in _names(cmd.tokens):
                kept = set(present)
            stripped |= present & needed - kept
            present = kept
        elif cmd.name == "RENAME":
            renamed = _renamed_away(cmd.tokens)
            stripped |= present & renamed
            present -= renamed
        elif cmd.name == "EVAL":
            assigned = _assigned(cmd.tokens)
            stripped |= present & assigned
            present -= assigned
    missing = [name for name in _META if name not in requested]
    dropped = [name for name in _META if name in stripped]
    return missing, dropped


def _matched(present: set[str], names: list[str]) -> set[str]:
    """Metadata fields ``names`` removes or keeps. ``*`` and ``_*`` match every metadata field."""
    if "*" in names or "_*" in names:
        return set(present)
    return {name for name in present if name in names}


def _renamed_away(tokens: tuple[Token, ...]) -> set[str]:
    gone: set[str] = set()
    for i, tok in enumerate(tokens[:-2]):
        if tok.kind == "ident" and tok.text.upper() == "AS":
            continue
        nxt = tokens[i + 1]
        if nxt.kind == "ident" and nxt.text.upper() == "AS" and _unquote(tok).startswith("_"):
            gone.add(_unquote(tok))
    return gone


def _assigned(tokens: tuple[Token, ...]) -> set[str]:
    gone: set[str] = set()
    for i, tok in enumerate(tokens[:-1]):
        if tokens[i + 1].text == "=" and _unquote(tok).startswith("_"):
            gone.add(_unquote(tok))
    return gone


def _norm(text: str) -> str:
    return re.sub(r"\s+", "", text).casefold()


def _distinctive(description: str) -> list[str]:
    found: list[str] = []
    for pattern in (_EXPORT, _FILENAME, _BARE_EXT):
        found.extend(match.group(1) for match in pattern.finditer(description))
    for match in _QUOTED.finditer(description):
        value = match.group(1).strip()
        if value and " " not in value:
            found.append(value)
    seen: set[str] = set()
    unique: list[str] = []
    for item in found:
        key = _norm(item)
        if key not in seen:
            seen.add(key)
            unique.append(item)
    return unique


def _missing_literals(description: str, query: str) -> list[str]:
    folded = _norm(query)
    return [item for item in _distinctive(description) if _norm(item) not in folded]


def _families(text: str) -> set[str]:
    return {name for name, pattern in _FAMILY_WORDS.items() if pattern.search(text)}


def _family_of(field: str) -> str | None:
    folded = field.casefold()
    for prefix, family in _FIELD_FAMILIES:
        if folded.startswith(prefix):
            return family
    return None


def _constrained(query: str, language: str, extra_fields: Iterable[str]) -> set[str]:
    fields = {field.casefold() for field in extra_fields}
    if language == "esql":
        try:
            info = inspect(query)
        except EsqlSyntaxError:
            return fields
        for cmd in info.commands:
            if cmd.name != "WHERE":
                continue
            for tok in cmd.tokens:
                if tok.kind in ("ident", "quoted_ident"):
                    name = _unquote(tok)
                    if "." in name:
                        fields.add(name.casefold())
        return fields
    fields.update(match.group(1).casefold() for match in _EQL_FIELD.finditer(query))
    return fields


def _tech_hit(left: set[str], right: set[str]) -> bool:
    if not left or not right:
        return False
    if left & right:
        return True
    return any(
        one.startswith(other + ".") or other.startswith(one + ".")
        for one in left
        for other in right
    )


def _hit_ids(wanted: set[str], have: tuple[str, ...]) -> set[str]:
    upper = {item.upper() for item in have}
    direct = wanted & upper
    if direct:
        return direct
    return {
        item
        for item in upper
        if any(item.startswith(one + ".") or one.startswith(item + ".") for one in wanted)
    }


def _same_entity(entity: str, entities: set[str]) -> bool:
    folded = entity.casefold()
    for other in entities:
        name = other.casefold()
        if folded == name or folded.startswith(name + ".") or name.startswith(folded + "."):
            return True
    return False
