"""Deterministic comparison of a model's text with the evidence it cites.

A model that writes an observation, a finding or a summary invents numbers and times and
asserts causal links that no result shows. This module builds, by code, the set of values a
text may use (:class:`AllowedSet`: everything that occurs in the cited results, in the
intent / hypothesis / query text, and a few derivations), extracts the numbers and times a
text actually uses (:func:`unsupported`), and detects causal / outcome wording
(:func:`causal_markers`). It never interprets a sentence beyond that.

Pure functions, no I/O: the hunt service decides what to load and how to react.
"""

from __future__ import annotations

import bisect
import json
import re
from collections.abc import Iterable, Sequence
from datetime import UTC, datetime
from typing import Any

#: rows of a stored result that are scanned for allowed numbers and times
ROW_SCAN_CAP = 10_000
#: longest cell (characters) scanned for numbers
_CELL_SCAN_CHARS = 400
#: raw payload characters scanned when a stored result has no rows/columns structure
_RAW_SCAN_CHARS = 2_000_000
_HEADLINE_CAP = 120
_KEY_STAMPS = 40

# ---------------------------------------------------------------- what is not a claim

_QUOTED = re.compile(r"`[^`\n]*`|\"[^\"\n]*\"|(?<!\w)'[^'\n]{1,200}'(?!\w)")
_ISO = re.compile(
    r"\b\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:[.,]\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?)?"
)
_DMY = re.compile(r"(?<![\d.])\d{1,2}[./]\d{1,2}[./]\d{2,4}\b")
_CLOCK = re.compile(r"(?<![\d:.])(\d{1,2}):(\d{2})(?::(\d{2})(?:[.,]\d+)?)?(?![\d:])")
_IPV4 = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?(?:/\d{1,2})?(?!\d)")
_TECHNIQUE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.IGNORECASE)
_CVE = re.compile(r"\bCVE-\d{4}-\d{3,7}\b", re.IGNORECASE)
_HYPHEN_ID = re.compile(r"\b[A-Za-z][A-Za-z0-9_]*-\d+\b")
_HEX_RUN = re.compile(r"\b(?=[0-9a-f]*\d)(?=[0-9a-f]*[a-f])[0-9a-f]{7,}\b", re.IGNORECASE)
_VERSION = re.compile(r"(?<![\d.])\d+(?:\.\d+){2,}\b")
_SKIP = (_QUOTED, _IPV4, _VERSION, _DMY, _TECHNIQUE, _CVE, _HYPHEN_ID, _HEX_RUN)

_NUMBER = re.compile(
    r"(?<![\w.,])(?P<num>\d{1,3}(?:[ ,.]\d{3})+(?:[.,]\d+)?|\d+(?:[.,]\d+)?)"
    r"(?:\s?(?P<unit>ms|min|sec|m|s|h|k|x|×|%)(?!\w))?(?!\w)"
)
_PLAIN_NUMBER = re.compile(r"\d+(?:\.\d+)?")
_DURATION_WORD = re.compile(
    r"\s*(?P<w>sekund\w*|second\w*|sec\b|min\w*|godzin\w*|hour\w*|hrs?\b|s\b|m\b|h\b)",
    re.IGNORECASE,
)
_SMALL_ORDINALS = (0, 1, 2)

# ---------------------------------------------------------------- causal wording

#: stems (regular expressions, matched case-insensitively at a word start) of wording that
#: states a causal link or a successful compromise. One list for both languages: the text a
#: model writes follows the output language, the rule does not depend on it.
CAUSAL_MARKERS: tuple[str, ...] = (
    # English
    r"led to",
    r"resulted? in",
    r"resulting in",
    r"was then used",
    r"were then used",
    r"used to",
    r"compromis",
    r"successful",
    r"gained access",
    r"after which",
    # Polish
    r"skutk",
    r"doprowadzi",
    r"posłuż",
    r"wykorzystan\w* do",
    r"przejęt",
    r"skompromitowan",
    r"kompromitacj",
    r"uzyskał\w* dostęp",
    r"udan",
    r"w wyniku",
    r"dzięki temu",
)
_CAUSAL = re.compile(r"(?<!\w)(?:" + "|".join(CAUSAL_MARKERS) + r")", re.IGNORECASE)


def causal_markers(text: str) -> list[str]:
    """The causal / outcome wording found in ``text`` (matched text, lower case, deduplicated)."""
    return list(dict.fromkeys(m.group(0).lower() for m in _CAUSAL.finditer(text)))


# ---------------------------------------------------------------- time handling


def parse_stamp(value: Any) -> datetime | None:
    """A timestamp from a datetime or an ISO-8601 string (naive means UTC), at second precision."""
    if isinstance(value, datetime):
        stamp = value
    elif isinstance(value, str) and len(value) >= 10 and value[:4].isdigit():
        try:
            stamp = datetime.fromisoformat(value.strip().replace("Z", "+00:00").replace(",", "."))
        except ValueError:
            return None
    else:
        return None
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=UTC)
    return stamp.astimezone(UTC).replace(microsecond=0)


def _clock_strings(stamp: datetime) -> tuple[str, str]:
    return stamp.strftime("%H:%M"), stamp.strftime("%H:%M:%S")


def _decimals(value: float) -> int:
    text = repr(round(value, 6))
    return len(text.split(".")[1].rstrip("0")) if "." in text else 0


# ---------------------------------------------------------------- the allowed set


class AllowedSet:
    """Numbers and times a text may use, built from evidence by code."""

    def __init__(self) -> None:
        self._ints: set[int] = set()
        self._floats: list[float] = []
        self._floats_sorted = True
        #: the few numbers a derived percentage may be computed from (counts, distinct, ...)
        self.headline: list[float] = []
        self._stamps: set[datetime] = set()
        self._clock: set[str] = set()
        self._dates: set[str] = set()
        self._durations: list[float] | None = None

    # -- building

    def add_number(self, value: float, *, headline: bool = False) -> None:
        if isinstance(value, bool):
            return
        if float(value).is_integer():
            self._ints.add(int(value))
        else:
            self._floats.append(float(value))
            self._floats_sorted = False
        if headline and len(self.headline) < _HEADLINE_CAP:
            self.headline.append(float(value))

    def add_stamp(self, stamp: datetime, *, components: bool = True) -> None:
        """A moment a text may name. ``components`` also allows its year, month and day as
        numbers (for the timestamps of a result; not for a query window's bounds)."""
        stamp = stamp.astimezone(UTC).replace(microsecond=0)
        if stamp in self._stamps:
            return
        self._stamps.add(stamp)
        self._clock.update(_clock_strings(stamp))
        self._dates.add(stamp.date().isoformat())
        if components:
            self._ints.update((stamp.year, stamp.month, stamp.day))
        self._durations = None

    def add_text(self, text: str) -> None:
        """Everything a piece of context text (intent, hypothesis, query, an observation the
        finding cites) names: numbers, timestamps and clock times."""
        numbers, stamps, clocks, dates = _scan(text)
        for n in numbers:
            for v in _candidates(n.raw):
                self.add_number(v)
        for s in stamps:
            self.add_stamp(s)
        self._clock.update(clocks)
        self._dates.update(dates)
        for found in _PLAIN_NUMBER.findall(_ISO.sub(" ", text)):
            self.add_number(float(found))  # a timestamp's digits are not numbers

    def add_rows(self, rows: Iterable[Sequence[Any]]) -> None:
        for count, row in enumerate(rows):
            if count >= ROW_SCAN_CAP:
                break
            for cell in row:
                self._add_cell(cell)

    def _add_cell(self, cell: Any) -> None:
        if cell is None or isinstance(cell, bool):
            return
        if isinstance(cell, int | float):
            self.add_number(cell)
        elif isinstance(cell, str):
            if len(cell) > _CELL_SCAN_CHARS:
                cell = cell[:_CELL_SCAN_CHARS]
            if not any(c.isdigit() for c in cell):
                return
            if (stamp := parse_stamp(cell)) is not None:
                self.add_stamp(stamp)  # its digits are not numbers a text may quote
                return
            for found in _PLAIN_NUMBER.findall(cell):
                self.add_number(float(found))
        elif isinstance(cell, list):
            for item in cell[:20]:
                self._add_cell(item)

    def add_raw(self, text: str) -> None:
        """A stored result without a rows/columns structure: every number and ISO time in it."""
        text = text[:_RAW_SCAN_CHARS]
        for found in _PLAIN_NUMBER.findall(text):
            self.add_number(float(found))
        for m in _ISO.finditer(text):
            if (stamp := parse_stamp(m.group(0))) is not None:
                self.add_stamp(stamp)

    def merge(self, other: AllowedSet) -> None:
        self._ints |= other._ints
        self._floats += other._floats
        self._floats_sorted = False
        self.headline = (self.headline + other.headline)[:_HEADLINE_CAP]
        self._stamps |= other._stamps
        self._clock |= other._clock
        self._dates |= other._dates
        self._durations = None

    # -- queries

    def _float_within(self, value: float, tol: float) -> bool:
        if not self._floats_sorted:
            self._floats.sort()
            self._floats_sorted = True
        lo = bisect.bisect_left(self._floats, value - tol - 1e-9)
        return lo < len(self._floats) and self._floats[lo] <= value + tol + 1e-9

    def has_number(self, value: float) -> bool:
        """An integer matches an integer exactly (or a decimal that rounds to it); a decimal
        matches within its own rounding unit."""
        if value in _SMALL_ORDINALS:
            return True
        digits = _decimals(value)
        if digits == 0:
            return int(value) in self._ints or self._float_within(value, 0.5)
        tol = 10.0**-digits
        near = range(int(value - tol) - 1, int(value + tol) + 2)
        return any(c in self._ints and abs(c - value) <= tol for c in near) or self._float_within(
            value, tol
        )

    def has_percentage(self, value: float) -> bool:
        base = self.headline
        for a in base:
            for b in base:
                if b and abs(100.0 * a / b - value) <= 0.5 + 1e-9:
                    return True
        return False

    def _duration_seconds(self) -> list[float]:
        if self._durations is None:
            stamps = sorted(self._stamps)
            if len(stamps) > _KEY_STAMPS:
                stamps = stamps[: _KEY_STAMPS // 2] + stamps[-_KEY_STAMPS // 2 :]
            diffs = {
                float((b - a).total_seconds())
                for i, a in enumerate(stamps)
                for b in stamps[i + 1 :]
            }
            if len(self._stamps) > 1:
                ordered = sorted(self._stamps)
                span = (ordered[-1] - ordered[0]).total_seconds()
                diffs.add(span / (len(ordered) - 1))
            self._durations = sorted(diffs)
        return self._durations

    def has_duration(self, value: float, unit: str) -> bool:
        scale = {"s": 1.0, "m": 60.0, "h": 3600.0}[unit]
        digits = _decimals(value)
        tol = 0.5 if digits == 0 else 10.0**-digits
        wanted = value * scale
        window = tol * scale
        diffs = self._duration_seconds()
        lo = bisect.bisect_left(diffs, wanted - window - 1e-9)
        return lo < len(diffs) and diffs[lo] <= wanted + window + 1e-9

    def has_clock(self, text: str) -> bool:
        return text in self._clock

    def has_stamp(self, stamp: datetime, *, minutes_only: bool) -> bool:
        if not minutes_only:
            return stamp in self._stamps
        return any(s.replace(second=0) == stamp.replace(second=0) for s in self._stamps)

    def has_date(self, iso_date: str) -> bool:
        return iso_date in self._dates


# ---------------------------------------------------------------- tokens of a text


class _Num:
    __slots__ = ("raw", "unit")

    def __init__(self, raw: str, unit: str | None) -> None:
        self.raw = raw
        self.unit = unit


def _candidates(raw: str) -> list[float]:
    """Every value a written number may mean: ``1,234`` is 1234 or 1.234, ``34,6`` is 34.6."""
    out: set[float] = set()
    compact = raw.replace(" ", "")
    for text in (
        compact.replace(",", ""),
        compact.replace(".", "").replace(",", "."),
        compact.replace(",", "."),
    ):
        try:
            out.add(float(text))
        except ValueError:
            continue
    return sorted(out)


def _scan(text: str) -> tuple[list[_Num], list[datetime], set[str], set[str]]:
    """(numbers, full timestamps, clock strings, dates) of a text, with what is no claim
    (quoted command lines, addresses, ids, versions, timestamps) taken out of the numbers."""
    stamps: list[datetime] = []
    clocks: set[str] = set()
    dates: set[str] = set()

    def take_iso(m: re.Match[str]) -> str:
        if (stamp := parse_stamp(m.group(0))) is not None:
            stamps.append(stamp)
            dates.add(stamp.date().isoformat())
            clocks.update(_clock_strings(stamp))
        return " "

    body = _QUOTED.sub(" ", text)
    body = _ISO.sub(take_iso, body)
    for pattern in _SKIP[1:]:
        body = pattern.sub(" ", body)

    def take_clock(m: re.Match[str]) -> str:
        hh, mm, ss = m.group(1), m.group(2), m.group(3)
        if int(hh) < 24 and int(mm) < 60:
            clocks.add(f"{int(hh):02d}:{mm}")
            if ss:
                clocks.add(f"{int(hh):02d}:{mm}:{ss}")
        return " "

    body = _CLOCK.sub(take_clock, body)
    numbers = []
    for m in _NUMBER.finditer(body):
        unit = m.group("unit")
        if unit is None and (word := _DURATION_WORD.match(body, m.end())):
            unit = _word_unit(word.group("w"))
        numbers.append(_Num(m.group("num"), unit))
    return numbers, stamps, clocks, dates


def _word_unit(word: str) -> str | None:
    low = word.lower()
    if low.startswith(("sek", "sec")) or low == "s":
        return "s"
    if low.startswith("min") or low == "m":
        return "m"
    if low.startswith(("god", "hour", "hr")) or low == "h":
        return "h"
    return None


def _num_supported(num: _Num, allowed: AllowedSet) -> bool:
    values = _candidates(num.raw)
    unit = {"sec": "s", "min": "m"}.get(num.unit or "", num.unit)
    if unit == "k":
        values = [*values, *(v * 1000 for v in values)]
    for value in values:
        if allowed.has_number(value):
            return True
        if unit == "%" and allowed.has_percentage(value):
            return True
        if unit in ("s", "m", "h") and allowed.has_duration(value, unit):
            return True
    return False


def unsupported(text: str, allowed: AllowedSet) -> list[str]:
    """Numbers and times in ``text`` that ``allowed`` does not cover, as written, in order of
    appearance and without repeats."""
    numbers, stamps, clocks, _dates = _scan(text)
    out: list[str] = []
    for num in numbers:
        if not _num_supported(num, allowed):
            out.append(num.raw)
    for m in _ISO.finditer(_QUOTED.sub(" ", text)):
        stamp = parse_stamp(m.group(0))
        raw = m.group(0)
        if stamp is None:
            continue
        has_time = "T" in raw or " " in raw
        if has_time:
            minutes_only = raw.count(":") < 2
            if not allowed.has_stamp(stamp, minutes_only=minutes_only):
                out.append(raw)
        elif not allowed.has_date(stamp.date().isoformat()):
            out.append(raw)
    iso_clocks = {c for s in stamps for c in _clock_strings(s)}
    for clock in sorted(clocks - iso_clocks, key=lambda c: (len(c), c)):
        if not allowed.has_clock(clock):
            out.append(clock)
    return list(dict.fromkeys(out))


# ---------------------------------------------------------------- stored results


def load_result_payload(
    raw: bytes,
) -> tuple[list[tuple[str, str]], list[list[Any]], bool, str | None]:
    """(columns as (name, type), rows, truncated, raw_text) of a stored result. ``raw_text`` is
    set (and rows are empty) when the payload has no rows/columns structure, e.g. a network
    session list."""
    try:
        payload = json.loads(raw)
    except ValueError:
        return [], [], False, raw.decode("utf-8", "replace")
    if isinstance(payload, dict) and isinstance(payload.get("rows"), list):
        columns = [
            (str(c["name"]), str(c.get("type", ""))) if isinstance(c, dict) else (str(c), "")
            for c in payload.get("columns", [])
        ]
        return columns, payload["rows"], bool(payload.get("truncated")), None
    return [], [], False, raw.decode("utf-8", "replace")
