"""Deterministic consistency gates between what the model proposes and the validated rule.

* Sigma vs the Elastic rule: the Sigma file is a portable twin of the validated query. It may
  not use unknown fields, may not be materially broader than the query, and its logsource must
  fit the telemetry family of the dataset the query reads. pySigma "converts fine" proves
  nothing about any of that.
* Suricata header vs the declared scope (indicator / behaviour) plus the sentence that states
  that scope in the candidate description (written by code, not by the model).
* Replay recall note.

Everything here is heuristic text inspection, on purpose: it is a gate that can only reject, never
a second parser.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from ogar.detection.models import SigmaSpec
from ogar.guard.esql_inspect import EsqlSyntaxError, Token, inspect

MIN_CORE = 4  # literals shorter than this (GET, 80, ...) are too weak to demand in the Sigma
DATASET_FIELDS = {"event.dataset", "data_stream.dataset"}

#: one requirement = alternatives of which the Sigma must carry at least one: (field, literal)
Alternatives = list[tuple[str, str]]


@dataclass
class RuleProfile:
    datasets: set[str] = field(default_factory=set)
    requirements: list[Alternatives] = field(default_factory=list)


def _unquote(text: str) -> str:
    if text.startswith('"""'):
        return text[3:-3]
    return text[1:-1] if len(text) >= 2 and text[0] == text[-1] == '"' else text


def _field_like(tok: Token) -> bool:
    return tok.kind in ("ident", "quoted_ident")


def _name(tok: Token) -> str:
    return tok.text[1:-1].replace("``", "`") if tok.kind == "quoted_ident" else tok.text


def _esql_literals(tokens: tuple[Token, ...]) -> list[tuple[str, list[str]]]:
    """(field, literal values) for ==, LIKE, IN and starts_with/ends_with/contains terms."""
    out: list[tuple[str, list[str]]] = []
    n = len(tokens)
    for i, tok in enumerate(tokens):
        if not _field_like(tok):
            continue
        prev = tokens[i - 1] if i else None
        negated = prev is not None and prev.kind == "ident" and prev.text.upper() == "NOT"
        nxt = tokens[i + 1] if i + 1 < n else None
        if nxt is None:
            continue
        if (
            tok.kind == "ident"
            and tok.text.lower() in ("starts_with", "ends_with", "contains")
            and nxt.text == "("
        ):
            # starts_with(field, "x")
            if (
                i + 4 < n
                and tokens[i + 3].text == ","
                and tokens[i + 4].kind == "string"
                and _field_like(tokens[i + 2])
                and not negated
            ):
                out.append((_name(tokens[i + 2]), [_unquote(tokens[i + 4].text)]))
            continue
        if negated:
            continue
        third = tokens[i + 2] if i + 2 < n else None
        if nxt.text == "==" and third is not None and third.kind == "string":
            out.append((_name(tok), [_unquote(third.text)]))
        elif nxt.kind == "ident" and nxt.text.upper() == "LIKE" and third is not None:
            if third.kind == "string":
                out.append((_name(tok), [_unquote(third.text)]))
            elif third.text == "(":
                out.append((_name(tok), _strings_until_close(tokens, i + 3)))
        elif (
            nxt.kind == "ident"
            and nxt.text.upper() == "IN"
            and third is not None
            and third.text == "("
        ):
            out.append((_name(tok), _strings_until_close(tokens, i + 3)))
    return [(f, v) for f, v in out if v]


def _strings_until_close(tokens: tuple[Token, ...], start: int) -> list[str]:
    values: list[str] = []
    for tok in tokens[start:]:
        if tok.text == ")":
            break
        if tok.kind == "string":
            values.append(_unquote(tok.text))
    return values


_EQL_TERM = re.compile(
    r"""([A-Za-z_@][\w.@]*)\s*(?:(?P<eq>==|:)|(?P<like>like~?)|(?P<in>in~?))\s*
        (?:"(?P<one>(?:\\.|[^"\\])*)"|\((?P<many>[^)]*)\))""",
    re.VERBOSE | re.IGNORECASE,
)


def _eql_literals(text: str) -> list[tuple[str, list[str]]]:
    out: list[tuple[str, list[str]]] = []
    for m in _EQL_TERM.finditer(text):
        if text[: m.start()].rstrip().lower().endswith("not"):
            continue
        if m.group("one") is not None and not m.group("in"):
            out.append((m.group(1), [m.group("one")]))
        elif m.group("many") is not None:
            out.append((m.group(1), re.findall(r'"((?:\\.|[^"\\])*)"', m.group("many"))))
    return [(f, v) for f, v in out if v]


def _profile(language: str, query: str) -> RuleProfile:
    prof = RuleProfile()
    groups: list[tuple[bool, list[tuple[str, list[str]]]]] = []  # (has_or, literals)
    if language == "esql":
        try:
            info = inspect(query)
        except EsqlSyntaxError:
            return prof
        for cmd in info.commands:
            if cmd.name != "WHERE":
                continue
            has_or = any(t.kind == "ident" and t.text.upper() == "OR" for t in cmd.tokens)
            groups.append((has_or, _esql_literals(cmd.tokens)))
    else:
        lowered = f" {query.lower()} "
        groups.append((" or " in lowered or "sequence" in lowered, _eql_literals(query)))
    for has_or, literals in groups:
        alts: Alternatives = []
        for fld, values in literals:
            if fld in DATASET_FIELDS:
                prof.datasets.update(values)
                continue
            if has_or:
                alts += [(fld, v) for v in values]
            elif len(values) == 1:
                prof.requirements.append([(fld, values[0])])
            else:  # IN (...): any one value satisfies
                prof.requirements.append([(fld, v) for v in values])
        if has_or and alts:
            prof.requirements.append(alts)
    return prof


def _core(value: str) -> str:
    """Longest literal fragment between wildcards, lower-cased."""
    parts = [p for p in re.split(r"[*?]", value) if p]
    return max(parts, key=len).lower() if parts else ""


def _sigma_cores(spec: SigmaSpec) -> list[str]:
    cores: list[str] = []
    for value in spec.selection.values():
        for item in value if isinstance(value, list) else [value]:
            core = _core(str(item))
            if core:
                cores.append(core)
    return cores


def _satisfied(alts: Alternatives, sigma_cores: list[str]) -> bool:
    for _, literal in alts:
        core = _core(literal)
        for sv in sigma_cores:
            if core in sv or (sv in core and len(sv) >= max(MIN_CORE, len(core) // 2)):
                return True
    return False


_LUCENE_FIELD = re.compile(r"(?:^|[\s(])([A-Za-z_@][\w.@]*):")


def converted_fields(lucene: str) -> list[str]:
    """Field names of the converted (ECS-mapped) pySigma query."""
    seen: dict[str, None] = {}
    for name in _LUCENE_FIELD.findall(lucene):
        seen[name.removesuffix(".caseless")] = None
    return list(seen)


NETWORK_FAMILIES = {"zeek", "suricata"}
_HOST_PRODUCTS = {"windows", "linux", "macos"}
_HOST_CATEGORIES = {
    "process_creation", "process_access", "file_event", "file_access", "file_delete",
    "file_change", "image_load", "driver_load", "registry_set", "registry_add",
    "registry_delete", "registry_event", "create_remote_thread", "pipe_created", "wmi_event",
}  # fmt: skip
_SENSOR_PRODUCTS = {"zeek", "bro", "suricata", "firewall"}


def dataset_family(dataset: str, sources: Iterable[Mapping[str, Any]]) -> str:
    """Telemetry family of a dataset: what discovery recorded, else the dataset prefix."""
    wanted = dataset.lower()
    for src in sources:
        if str(src.get("dataset", "")).lower() == wanted and src.get("family"):
            return str(src["family"])
    head = wanted.split(".")[0].replace("*", "")
    return head if head in NETWORK_FAMILIES else "other"


def _logsource_problem(spec: SigmaSpec, families: set[str]) -> str | None:
    if len(families) != 1:
        return None
    family = next(iter(families))
    product, category = spec.product.lower(), (spec.category or "").lower()
    if family in NETWORK_FAMILIES and (product in _HOST_PRODUCTS or category in _HOST_CATEGORIES):
        return (
            f"logsource ({spec.product}/{spec.category or spec.service or '-'}) is a host "
            f"logsource but the rule reads the network-sensor dataset family '{family}'"
        )
    if family == "endpoint" and product in _SENSOR_PRODUCTS:
        return (
            f"logsource product '{spec.product}' is a network sensor but the rule reads "
            "endpoint telemetry"
        )
    return None


def check_sigma(
    spec: SigmaSpec,
    *,
    converted: str,
    language: str,
    query: str,
    known_fields: Iterable[str] | None,
    sources: Iterable[Mapping[str, Any]],
) -> list[str]:
    """Problems that make the Sigma untrustworthy next to the rule; empty means accepted."""
    problems: list[str] = []
    prof = _profile(language, query)
    if known_fields is not None:
        known = set(known_fields)
        unknown = [f for f in converted_fields(converted) if f not in known]
        if unknown:
            problems.append(
                "fields not present in this environment's field caps: " + ", ".join(unknown)
            )
    cores = _sigma_cores(spec)
    required = [
        alts for alts in prof.requirements if any(len(_core(v)) >= MIN_CORE for _, v in alts)
    ]
    for alts in required:
        if not _satisfied(alts, cores):
            wanted = " or ".join(f'{f} = "{v}"' for f, v in alts[:3])
            problems.append(
                f"broader than the rule: the rule requires {wanted} but the Sigma selection has "
                "no matching value"
            )
    if prof.requirements and not cores:
        problems.append("the Sigma selection has no values to match on")
    for key, value in spec.selection.items():
        name, _, mods = key.partition("|")
        parts = mods.lower().split("|") if mods else []
        exact = not ({"contains", "startswith", "endswith", "re", "cidr"} & set(parts))
        distinct = {str(v) for v in value} if isinstance(value, list) else set()
        if "all" in parts and exact and len(distinct) > 1:
            problems.append(
                f"never matches: '{key}' requires {len(distinct)} different exact values in the "
                f"one field {name} at the same time; drop |all to mean any of them"
            )
    families = {dataset_family(d, sources) for d in prof.datasets}
    logsource = _logsource_problem(spec, families)
    if logsource:
        problems.append(logsource)
    return problems


# ------------------------------------------------------------------ Suricata scope

_RULE_HEAD = re.compile(
    r"^\w+\s+(?P<proto>\S+)\s+(?P<src>\S+)\s+(?P<sport>\S+)\s+(?:->|<>)\s+(?P<dst>\S+)\s+"
    r"(?P<dport>\S+)\s*\((?P<opts>.*)\)\s*$",
    re.DOTALL,
)
_IPV4 = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?$")
_NAME_BUFFER = re.compile(
    r"\b(?:http\.host|dns\.query|tls\.sni)\b[^;]*;(?:[^;]*;)*?\s*content\s*:\s*\"([^\"]+)\"",
)


def _pinned(token: str) -> list[str]:
    """Literal, non-negated addresses in a Suricata address token."""
    items = [i.strip() for i in token.strip("[]").split(",")]
    return [
        i
        for i in items
        if i and not i.startswith(("!", "$")) and i != "any" and (_IPV4.match(i) or ":" in i)
    ]


@dataclass(frozen=True)
class SuricataScope:
    problems: list[str]
    sentence: str


def check_suricata_scope(rule: str, scope: str, language: str = "en") -> SuricataScope:
    """Header vs declared scope; also the fixed scope sentence for the description."""
    m = _RULE_HEAD.match(" ".join(rule.split()))
    if m is None:
        return SuricataScope([], "")
    src, dst = _pinned(m["src"]), _pinned(m["dst"])
    name_match = _NAME_BUFFER.search(m["opts"])
    pins_name = name_match is not None
    problems: list[str] = []
    if scope == "behaviour":
        if src or dst:
            problems.append(
                f"scope is 'behaviour' but the header pins literal address(es) "
                f"{', '.join(src + dst)}: use any/$EXTERNAL_NET/$HOME_NET, or declare "
                "scope 'indicator' if the address itself is the indicator"
            )
        if pins_name:
            problems.append(
                "scope is 'behaviour' but the rule matches one specific name "
                f"({name_match.group(1) if name_match else ''}): declare scope 'indicator'"
            )
    else:
        if not (src or dst or pins_name):
            problems.append(
                "scope is 'indicator' but the rule pins no address or name: the header is "
                "any/variables only; declare scope 'behaviour'"
            )
    pl = language == "pl"
    if scope == "indicator":
        what = []
        if dst:
            what.append(("celu" if pl else "destination") + " " + ", ".join(dst))
        if src:
            what.append(("źródła" if pl else "source") + " " + ", ".join(src))
        if name_match:
            what.append(("nazwy" if pl else "name") + f" {name_match.group(1)}")
        text = " + ".join(what) or ("wskaźnika" if pl else "the indicator")
        sentence = (
            f"Zakres: wskaźnik — alarmuje wyłącznie dla {text}"
            if pl
            else f"Scope: indicator — fires only for {text}"
        )
    else:
        wide = m["dst"] in ("any", "$EXTERNAL_NET")
        text = (
            ("dowolny cel" if pl else "any destination")
            if wide
            else (f"cel {m['dst']}" if pl else f"destination {m['dst']}")
        )
        sentence = f"Zakres: zachowanie — {text}" if pl else f"Scope: behaviour — {text}"
    return SuricataScope(problems, sentence)


def low_recall_note(alerts: int, known_events: int | None, pcap_sessions: int) -> str | None:
    """Non-blocking note when the replay fires on fewer than half of the known events."""
    if not known_events or alerts * 2 >= known_events:
        return None
    return (
        f"low_recall: the rule alerted {alerts} time(s) on the replayed attack PCAP, while the "
        f"finding's evidence lists {known_events} matching event(s); the replayed PCAP holds "
        f"{pcap_sessions} Arkime session(s). Thresholding, once-per-flow semantics or a PCAP "
        "that covers only part of the activity can explain this; the rule is not rejected."
    )
