"""Known emulation traces, recognised from the data itself: deterministic CONTEXT, never a verdict.

:mod:`ogar.emulation.context` lines a finding up against OGAR's own action table. That table is
empty on a fresh database, and Atomic Red Team is also run by hand, so a finding can name a
trace of emulation that no action explains: ``ogar-<hex>.cmd`` in %TEMP%, an account called
``T1136.001_CMD``. This module reads those from the finding's own text and data. A match says
"this looks like emulation tooling"; it never hides, drops or down-ranks a finding, it is not
given to any LLM agent, and real activity can use the same names, so the UI says "looks like".
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from typing import Any, Literal

from pydantic import BaseModel

from ogar.emulation.atomics import AtomicTest

TraceKind = Literal["ogar_runner", "atomic_convention", "atomic_bundle"]

MAX_TRACES = 10
_MATCH_CHARS = 120
_MAX_TEXT = 200_000
_BOUNDARY = r"(?<![0-9A-Za-z_-])"

#: the runner's temporary file for ``command_prompt`` tests (``emulation.service``)
_RUNNER = re.compile(_BOUNDARY + r"ogar-[0-9a-f]{32}\.cmd(?![0-9A-Za-z_])", re.IGNORECASE)

#: ``T1136.001_CMD``, ``T1053.005-Task``: an account / task / file named after the technique.
#: Case-sensitive; prose such as "T1003-style" is excluded by the lookahead.
_CONVENTION_NAME = re.compile(
    r"(?<![0-9A-Za-z_.-])T\d{4}(?:\.\d{3})?[_-]"
    r"(?!(?:style|based|related|like|technique|activity|alert|alerts|detection|rule)\b)\w+"
)
_CONVENTION_PATH = re.compile(
    r"AtomicRedTeam|atomic-red-team|[\\/]atomics[\\/]T\d{4}", re.IGNORECASE
)
_CONVENTION_PAYLOADS = re.compile(
    r"(?<![0-9A-Za-z_])ExternalPayloads(?![0-9A-Za-z_])", re.IGNORECASE
)
_CONVENTION_LITERAL = re.compile(
    r"(?<![0-9A-Za-z_])(?:Atomic task|Atomic Test)(?![0-9A-Za-z_])|"
    r"(?<![0-9A-Za-z_])Invoke-AtomicTest(?![0-9A-Za-z_])",
)
_CONVENTION = (_CONVENTION_NAME, _CONVENTION_PATH, _CONVENTION_PAYLOADS, _CONVENTION_LITERAL)

# ---------------------------------------------------------------- atomics-bundle literals

_MIN_LITERAL = 8
_IDENTIFIER = re.compile(r"^[\w.\-]+$")
_FILE_NAME = re.compile(r"^[\w.\-]+\.[A-Za-z0-9]{1,5}$")
#: operating-system binaries and well-known tools: they say nothing about who ran them
_GENERIC = frozenset(
    [
        "powershell.exe",
        "powershell_ise.exe",
        "rundll32.exe",
        "regsvr32.exe",
        "schtasks.exe",
        "certutil.exe",
        "bitsadmin.exe",
        "svchost.exe",
        "explorer.exe",
        "taskmgr.exe",
        "vssadmin.exe",
        "wscript.exe",
        "cscript.exe",
        "notepad.exe",
        "mimikatz.exe",
        "procdump.exe",
        "comsvcs.dll",
        "ntdsutil.exe",
    ]
)


class Trace(BaseModel):
    kind: TraceKind
    #: the text that matched, as it appeared
    match: str
    #: technique of the bundle test the literal belongs to (``atomic_bundle`` only)
    technique_id: str | None = None


class AtomicIndex(BaseModel):
    """Distinctive literals of the loaded atomics: lower-cased literal -> its one technique."""

    literals: dict[str, str] = {}
    _pattern: re.Pattern[str] | None = None

    def pattern(self) -> re.Pattern[str] | None:
        if not self.literals:
            return None
        if self._pattern is None:
            alt = "|".join(re.escape(x) for x in sorted(self.literals, key=len, reverse=True))
            self._pattern = re.compile(
                rf"(?<![0-9A-Za-z_.-])(?:{alt})(?![0-9A-Za-z_-])(?!\.[0-9A-Za-z_-])", re.IGNORECASE
            )
        return self._pattern


def _literals(value: str) -> list[str]:
    """Candidate literals of one default argument value: the value itself when it is a single
    identifier-like token, and the file name of a path. Short, numeric-only and generic ones
    are dropped; so are plain words (no ``_``, no digit, fewer than three dot-separated labels)."""
    value = value.strip().strip("\"'")
    out: list[str] = []
    if "://" not in value:
        base = re.split(r"[\\/]", value)[-1] if re.search(r"[\\/]", value) else value
        for cand in {value, base}:
            if _IDENTIFIER.match(cand) and (cand == base or _FILE_NAME.match(cand)):
                out.append(cand)
    keep = []
    for cand in out:
        low = cand.lower()
        if (
            len(cand) < _MIN_LITERAL
            or low in _GENERIC
            or cand.replace(".", "").isdigit()
            or not (re.search(r"[_0-9]", cand) or cand.count(".") >= 2)
            or re.fullmatch(r"[\d.]+", cand)
        ):
            continue
        keep.append(cand)
    return keep


def build_atomic_index(tests: Sequence[AtomicTest]) -> AtomicIndex:
    """Literals that belong to exactly one technique's tests (a literal shared by two techniques
    says nothing about which test ran, and is usually a generic value)."""
    owners: dict[str, set[str]] = {}
    for test in tests:
        values = list(test.arguments.values())
        for value in values:
            for lit in _literals(value):
                owners.setdefault(lit.lower(), set()).add(test.technique_id)
    return AtomicIndex(literals={k: next(iter(v)) for k, v in owners.items() if len(v) == 1})


_INDEX_CACHE: dict[int, AtomicIndex] = {}


def atomic_index_cached(tests: list[AtomicTest]) -> AtomicIndex:
    """:func:`build_atomic_index` once per loaded list (``load_tests_cached`` returns the same
    list object until the atomics folder changes)."""
    key = id(tests)
    if key not in _INDEX_CACHE:
        _INDEX_CACHE.clear()
        _INDEX_CACHE[key] = build_atomic_index(tests)
    return _INDEX_CACHE[key]


# ---------------------------------------------------------------- recogniser


def emulation_traces(texts: Iterable[str], index: AtomicIndex | None = None) -> list[Trace]:
    """Traces of OGAR's own runner and of Atomic Red Team found in ``texts`` (a finding's title,
    description, entities, its observations' text and data values). Pure; at most
    ``MAX_TRACES``, distinct by kind and lower-cased match, in order of first appearance."""
    found: dict[tuple[str, str], Trace] = {}

    def add(kind: TraceKind, match: str, technique: str | None = None) -> None:
        key = (kind, match.lower())
        if key not in found and len(found) < MAX_TRACES:
            found[key] = Trace(kind=kind, match=match[:_MATCH_CHARS], technique_id=technique)

    bundle = index.pattern() if index is not None else None
    for raw in texts:
        text = str(raw)[:_MAX_TEXT]
        for m in _RUNNER.finditer(text):
            add("ogar_runner", m.group())
        for pattern in _CONVENTION:
            for m in pattern.finditer(text):
                add("atomic_convention", m.group())
        if bundle is not None and index is not None:
            for m in bundle.finditer(text):
                add("atomic_bundle", m.group(), index.literals.get(m.group().lower()))
    return list(found.values())


def _strings(value: Any, out: list[str], depth: int = 0) -> None:
    if depth > 6:
        return
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, Mapping):
        for k, v in value.items():
            if isinstance(k, str):
                out.append(k)
            _strings(v, out, depth + 1)
    elif isinstance(value, (list, tuple)):
        for v in value:
            _strings(v, out, depth + 1)


def finding_texts(props: Mapping[str, Any], observations: Iterable[Mapping[str, Any]]) -> list[str]:
    """What to read for traces: the finding's title, description and entities, and each cited
    observation's text, one-line data and structured ``data`` values."""
    out: list[str] = [str(props.get("title") or ""), str(props.get("description") or "")]
    out += [str(e) for e in props.get("entities") or []]
    for obs in observations:
        out.append(str(obs.get("text") or ""))
        out.append(str(obs.get("data_line") or ""))
        _strings(obs.get("data"), out)
    return [t for t in out if t]
