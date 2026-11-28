"""The comparison of a model's text with the evidence: token extraction, the allowed set, the
false-positive guards and the causal lexicon (ogar.evidence.claims). Pure functions."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from ogar.backends.base import Column
from ogar.evidence.claims import (
    CAUSAL_MARKERS,
    AllowedSet,
    causal_markers,
    load_result_payload,
    unsupported,
)
from ogar.evidence.data import allowed_from_result, derive_data

T0 = datetime(2026, 11, 27, 19, 43, 37, tzinfo=UTC)
COLS = [
    Column(name="@timestamp", type="date"),
    Column(name="source.ip", type="ip"),
    Column(name="event.code", type="keyword"),
]


def rdp_sessions(n: int = 62, every_s: int = 30) -> list[list[Any]]:
    return [
        [(T0 + timedelta(seconds=every_s * i)).isoformat(), "192.0.2.11", "4624"] for i in range(n)
    ]


def allowed_for(rows: list[list[Any]], *context: str) -> AllowedSet:
    allowed = allowed_from_result(rows, derive_data(COLS, rows))
    for text in context:
        allowed.add_text(text)
    return allowed


# ------------------------------------------------------------------ the reviewed examples


def test_the_reviewed_counts_are_unsupported() -> None:
    # "WMIC ran 6 times" where the result had 2 process starts
    starts = [
        [T0.isoformat(), "192.0.2.12", "4688"],
        [(T0 + timedelta(seconds=5)).isoformat(), "192.0.2.12", "4688"],
    ]
    assert unsupported("WMIC ran 6 times on the host", allowed_for(starts)) == ["6"]
    assert unsupported("WMIC started 2 times", allowed_for(starts)) == []
    # "123 RDP sessions every 34.6 s" where the data had 62 events
    allowed = allowed_for(rdp_sessions())
    assert unsupported("123 RDP sessions every 34.6 s", allowed) == ["123", "34.6"]
    assert unsupported("62 RDP sessions every 30 s", allowed) == []


# ------------------------------------------------------------------ what must pass


@pytest.mark.parametrize(
    "text",
    [
        # IP octets, ports in addresses, CIDR masks, versions
        "192.0.2.11 connected to 198.51.100.7:8443 and 10.0.0.0/24 (build 10.0.19041)",
        # technique ids, CVE ids, hyphenated ids, hex fragments (ledger ids, hashes)
        "T1059.001 and T1021 per CVE-2021-44228 on host-07 via ms17-010, ledger 3f9a1c2e",
        # numbers inside quoted command lines and code spans
        'ran "wmic /node:10.1.1.9 process call create cmd.exe 4444 7777" and `net use 5555`',
        # dates and times of the result, any notation of the same moment
        "at 2026-11-27T19:43:37Z, 2026-11-27 19:43:37, 19:43:37 and 19:43",
        # small ordinals, ordinals written with suffix, ids glued to letters
        "1 host, the 5th attempt, DC01 and win10 and x64, 0 errors, 2 users",
        # the number is in the result: row count, event code
        "62 events with code 4624",
        # a duration between two timestamps of the result, and the mean interval
        "the span was 1830 s, about 30.5 minutes, one event every 30 s",
        # thousands separators in both notations, multipliers
        "62x repeated and ×62 again",
    ],
)
def test_benign_text_passes(text: str) -> None:
    assert unsupported(text, allowed_for(rdp_sessions())) == []


def test_numbers_of_the_intent_the_hypothesis_and_the_query_are_allowed() -> None:
    allowed = allowed_for(
        rdp_sessions(2),
        "Find event 4672 for threshold 15 on port 3389",  # intent / hypothesis
        "FROM logs-* | WHERE event.code == 4648 | LIMIT 200",  # the query
    )
    assert unsupported("event 4672, 15 attempts, port 3389, code 4648, limit 200", allowed) == []
    assert unsupported("event 5140 and 77 attempts", allowed) == ["5140", "77"]


def test_decimal_numbers_match_within_their_rounding() -> None:
    allowed = AllowedSet()
    allowed.add_number(34.5871)
    assert unsupported("interval 34.6 s", allowed) == []
    assert unsupported("interval 34.7", allowed) == ["34.7"]
    allowed.add_number(122.6)
    assert unsupported("123 of them", allowed) == []  # an integer may round a decimal


def test_thousands_separators_and_decimal_commas() -> None:
    allowed = AllowedSet()
    allowed.add_number(1234)
    allowed.add_number(34.6)
    assert unsupported("1,234 events, 1 234 events, 1.234 events", allowed) == []
    assert unsupported("interval 34,6 s", allowed) == []
    assert unsupported("1,235 events", allowed) == ["1,235"]


def test_percentages_are_allowed_when_derivable_from_two_headline_numbers() -> None:
    rows = rdp_sessions(40)
    allowed = allowed_for(rows)
    # 40 rows, one distinct source address (40), code 4624 x40 ... 100 * 40 / 40 = 100
    allowed.add_number(10, headline=True)
    assert unsupported("25% of the sessions", allowed) == []  # 10 / 40
    assert unsupported("26% of the sessions", allowed) == ["26"]
    assert unsupported("26 sessions", allowed) == ["26"]  # only a "%" is a ratio


def test_durations_need_a_unit_and_two_known_timestamps() -> None:
    allowed = allowed_for(rdp_sessions(5))  # 30 s apart: 30, 60, 90, 120
    assert unsupported("two logons 90 s apart", allowed) == []
    assert unsupported("two logons 2 minutes apart", allowed) == []
    assert unsupported("two logons 91 s apart", allowed) == ["91"]


def test_times_must_be_in_the_result() -> None:
    allowed = allowed_for(rdp_sessions(5))
    assert unsupported("19:44:07 and 2026-11-27T19:45:07Z", allowed) == []
    assert unsupported("at 22:10 and 2026-11-27T23:10:00Z", allowed) == [
        "2026-11-27T23:10:00Z",
        "22:10",
    ]
    assert unsupported("on 2026-12-01", allowed) == ["2026-12-01"]
    assert unsupported("on 2026-11-27", allowed) == []


def test_timestamps_of_other_zones_are_compared_in_utc() -> None:
    allowed = allowed_for(rdp_sessions(2))
    assert unsupported("at 2026-11-27T20:43:37+01:00", allowed) == []


def test_result_digits_of_a_timestamp_are_not_numbers_a_text_may_quote() -> None:
    allowed = allowed_for(rdp_sessions(3))
    # the seconds field of a row timestamp is 07 / 37 / 17...: "7" or "37" are not facts
    assert unsupported("7 hosts", allowed) == ["7"]


def test_empty_allowed_set_flags_every_number_but_small_ordinals() -> None:
    assert unsupported("0, 1 and 2 are fine, 3 is not", AllowedSet()) == ["3"]


def test_a_payload_without_rows_contributes_its_numbers() -> None:
    raw = b'{"sessions": [{"packets": 4711, "first": "2026-11-27T19:43:37Z"}]}'
    columns, rows, truncated, text = load_result_payload(raw)
    assert (columns, rows, truncated) == ([], [], False) and text is not None
    allowed = AllowedSet()
    allowed.add_raw(text)
    assert unsupported("4711 packets at 19:43:37", allowed) == []


def test_load_result_payload_reads_columns_with_types() -> None:
    raw = b'{"columns":[{"name":"a","type":"long"}],"rows":[[1]],"truncated":true}'
    assert load_result_payload(raw) == ([("a", "long")], [[1]], True, None)


# ------------------------------------------------------------------ the causal lexicon


@pytest.mark.parametrize(
    ("text", "marker"),
    [
        ("The spray led to a logon", "led to"),
        ("This resulted in remote execution", "resulted in"),
        ("The account was then used for WMI", "was then used"),
        ("tool used to move laterally", "used to"),
        ("The host was compromised", "compromis"),
        ("a successful logon", "successful"),
        ("successfully authenticated", "successful"),
        ("the actor gained access to the share", "gained access"),
        ("after which a task was created", "after which"),
        ("To miało skutki", "skutk"),
        ("co doprowadziło do uruchomienia", "doprowadzi"),
        ("konto posłużyło do ruchu bocznego", "posłuż"),
        ("konto wykorzystane do zdalnego wykonania", "wykorzystan"),
        ("Przejęte konto", "przejęt"),
        ("host skompromitowany", "skompromitowan"),
        ("doszło do kompromitacji", "kompromitacj"),
        ("napastnik uzyskał dostęp", "uzyskał dostęp"),
        ("udane logowanie", "udan"),
        ("w wyniku czego powstało zadanie", "w wyniku"),
        ("dzięki temu mógł działać", "dzięki temu"),
    ],
)
def test_causal_lexicon_both_languages(text: str, marker: str) -> None:
    assert any(m.startswith(marker.split()[0]) for m in causal_markers(text)), text


@pytest.mark.parametrize(
    "text",
    [
        "The logon was followed by a service creation 40 s later",
        "62 RDP sessions from one address in 30 minutes",
        "Po zalogowaniu nastąpiło utworzenie usługi",
        "unsuccessful attempts only",  # not a claim of success (the stem needs a word start)
        "the thread is mission critical",
    ],
)
def test_sequence_wording_is_not_causal(text: str) -> None:
    assert causal_markers(text) == []


def test_the_lexicon_is_one_constant_with_both_languages() -> None:
    assert "led to" in CAUSAL_MARKERS and "skutk" in CAUSAL_MARKERS
    assert len(set(CAUSAL_MARKERS)) == len(CAUSAL_MARKERS)
