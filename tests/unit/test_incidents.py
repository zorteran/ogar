"""Incident identity across missions (pure parts): key, grouping, headline, emulation traces."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from ogar.dco.reports import incident_headline
from ogar.emulation.atomics import AtomicTest, load_tests
from ogar.emulation.traces import (
    AtomicIndex,
    build_atomic_index,
    emulation_traces,
    finding_texts,
)
from ogar.graphs.kinds import finding_match_key
from ogar.knowledge.incidents import (
    IncidentMember,
    group_incidents,
    incident_key,
)

T0 = datetime(2026, 11, 20, 10, 0, tzinfo=UTC)
ALIAS = {"ws-01": "ws-01", "192.0.2.10": "ws-01", "ws-01.corp.test": "ws-01", "dc-01": "dc-01"}


def obs(start: datetime | None, end: datetime | None = None, **data: Any) -> dict[str, Any]:
    d: dict[str, Any] = dict(data)
    if start is not None:
        d["time_from"] = start.isoformat()
        d["time_to"] = (end or start).isoformat()
    return {"text": "t", "data": d}


def finding(
    title: str = "LSASS dump",
    techniques: tuple[str, ...] = ("T1003.001",),
    entities: tuple[str, ...] = ("ws-01", "C:\\Windows\\Temp\\lsass.dmp"),
    severity: str = "high",
) -> dict[str, Any]:
    return {
        "title": title,
        "description": "d",
        "severity": severity,
        "technique_ids": list(techniques),
        "entities": list(entities),
        "observation_ids": [],
    }


def member(
    props: dict[str, Any],
    observations: list[dict[str, Any]],
    mission: str = "m1",
    *,
    operation: str = "op",
    age_s: int = 0,
    review: dict[str, Any] | None = None,
) -> IncidentMember:
    return IncidentMember(
        id=str(uuid.uuid4()),
        props=props,
        observations=observations,
        mission_id=mission,
        mission_title=f"mission {mission}",
        operation_id=f"id-{operation}",
        operation=operation,
        created_at=T0 + timedelta(seconds=age_s),
        review=review,
    )


# ---------------------------------------------------------------- incident_key


def test_key_is_families_hosts_artifact_and_time() -> None:
    key = incident_key(
        finding(techniques=("T1003.002", "T1003.001", "T1059")),
        [obs(T0, T0 + timedelta(minutes=2)), obs(T0 + timedelta(minutes=5))],
        ALIAS,
    )
    assert key is not None
    assert key.families == ("T1003", "T1059")
    assert key.hosts == ("ws-01",) and key.artifact == "lsass.dmp"
    assert key.time_from == T0 and key.time_to == T0 + timedelta(minutes=5)
    assert key.key == "T1003,T1059|ws-01|lsass.dmp"


def test_no_technique_means_no_key() -> None:
    assert incident_key(finding(techniques=()), [obs(T0)], ALIAS) is None
    assert incident_key({"technique_ids": ["not-a-technique"], "entities": []}, []) is None


def test_ip_and_host_name_of_the_same_asset_are_one_host() -> None:
    by_name = incident_key(finding(entities=("WS-01.corp.test", "lsass.dmp")), [], ALIAS)
    by_ip = incident_key(finding(entities=("192.0.2.10", "lsass.dmp")), [], ALIAS)
    assert by_name is not None and by_ip is not None
    assert by_name.key == by_ip.key
    # an address the inventory does not know is still the host (private), unless the
    # observations' own address map names it
    bare = incident_key(finding(entities=("192.0.2.77", "lsass.dmp")), [], ALIAS)
    mapped = incident_key(
        finding(entities=("192.0.2.77", "lsass.dmp")),
        [{"data": {"address_map": {"192.0.2.77": "DC-01.corp.test"}}}],
        ALIAS,
    )
    assert bare is not None and bare.hosts == ("192.0.2.77",)
    assert mapped is not None and mapped.hosts == ("dc-01",)


def test_public_address_is_not_a_host() -> None:
    key = incident_key(finding(entities=("ws-01", "203.0.113.9")), [], ALIAS)
    assert key is not None and key.hosts == ("ws-01",) and key.artifact == "203.0.113.9"


@pytest.mark.parametrize(
    ("entities", "artifact"),
    [
        (("ws-01", "A" * 32), "a" * 32),  # hash beats everything
        (("ws-01", "C:\\x\\procdump.exe", "C:\\x\\lsass.dmp"), "lsass.dmp"),  # file over process
        (("ws-01", "procdump.exe", "CORP\\svc_backup"), "procdump.exe"),  # process over account
        (("ws-01", "CORP\\svc_backup", "evil.example.test"), "svc_backup"),  # account over domain
        (("ws-01", "T1136.001_CMD"), "t1136.001_cmd"),  # Atomic-style account name
        (("ws-01", "sam@corp.test"), "sam"),
        (("ws-01",), ""),
    ],
)
def test_artifact_is_the_most_specific_entity(entities: tuple[str, ...], artifact: str) -> None:
    key = incident_key(finding(entities=entities), [], ALIAS)
    assert key is not None and key.hosts == ("ws-01",) and key.artifact == artifact


def test_bare_name_is_a_host_without_an_inventory_and_a_name_with_one() -> None:
    plain = incident_key(finding(entities=("srv-9", "x.dmp")), [], None)
    assert plain is not None and plain.hosts == ("srv-9",)
    known = incident_key(finding(entities=("ws-01", "svc_backup")), [], ALIAS)
    assert known is not None and known.hosts == ("ws-01",) and known.artifact == "svc_backup"


def test_hosts_are_a_sorted_set_of_at_most_three() -> None:
    key = incident_key(
        finding(entities=("h-d", "h-b", "h-a", "h-c", "h-a")),
        [],
        {name: name for name in ("h-a", "h-b", "h-c", "h-d")},
    )
    assert key is not None and key.hosts == ("h-a", "h-b", "h-c")


# ---------------------------------------------------------------- group_incidents


def test_same_event_found_by_two_missions_with_different_wording_is_one_incident() -> None:
    a = member(finding("LSASS memory dump"), [obs(T0, T0 + timedelta(minutes=1))], "m1")
    b = member(
        finding("Credential dumping via procdump", entities=("192.0.2.10", "lsass.dmp", "x")),
        [obs(T0 + timedelta(minutes=3), T0 + timedelta(minutes=4))],
        "m2",
    )
    groups, ungrouped = group_incidents([a, b], ALIAS)
    assert ungrouped == [] and len(groups) == 1
    g = groups[0]
    assert g.size == 2 and {m["id"] for m in g.missions} == {"m1", "m2"}
    assert g.hosts == ["ws-01"] and g.artifact == "lsass.dmp" and not g.time_unknown
    assert g.first_seen == T0.isoformat() and g.severity == "high"
    assert g.techniques == ["T1003.001"]


def test_same_technique_and_host_but_other_artifact_is_two_incidents() -> None:
    a = member(finding(entities=("ws-01", "a.dmp")), [obs(T0)])
    b = member(finding(entities=("ws-01", "b.dmp")), [obs(T0)], "m2")
    groups, _ = group_incidents([a, b], ALIAS)
    assert len(groups) == 2


def test_other_family_or_other_host_is_a_different_incident() -> None:
    a = member(finding(), [obs(T0)])
    other_family = member(finding(techniques=("T1059.001",)), [obs(T0)], "m2")
    other_host = member(finding(entities=("dc-01", "lsass.dmp")), [obs(T0)], "m3")
    groups, _ = group_incidents([a, other_family, other_host], ALIAS)
    assert len(groups) == 3


def test_same_key_hours_apart_is_two_incidents_but_near_ranges_join() -> None:
    a = member(finding(), [obs(T0, T0 + timedelta(minutes=1))])
    near = member(finding(), [obs(T0 + timedelta(minutes=10))], "m2")  # gap of 9 min
    far = member(finding(), [obs(T0 + timedelta(hours=3))], "m3")
    groups, _ = group_incidents([a, near, far], ALIAS)
    assert sorted(g.size for g in groups) == [1, 2]
    pair = next(g for g in groups if g.size == 2)
    assert {m["id"] for m in pair.missions} == {"m1", "m2"}
    # a chain: each step within 10 minutes of the running end of the cluster
    chain = [member(finding(), [obs(T0 + timedelta(minutes=8 * i))], f"c{i}") for i in range(4)]
    assert [g.size for g in group_incidents(chain, ALIAS)[0]] == [4]
    # a long range keeps absorbing later findings that start inside it
    long = member(finding(), [obs(T0, T0 + timedelta(hours=2))], "l")
    inside = member(finding(), [obs(T0 + timedelta(hours=1, minutes=50))], "i")
    assert [g.size for g in group_incidents([long, inside], ALIAS)[0]] == [2]


def test_finding_without_a_technique_is_ungrouped_but_listed() -> None:
    a = member(finding(), [obs(T0)])
    loose = member(finding(techniques=()), [obs(T0)], "m2")
    groups, ungrouped = group_incidents([a, loose], ALIAS)
    assert len(groups) == 1 and ungrouped == [loose]


def test_no_time_data_groups_only_with_an_identical_key_and_is_flagged() -> None:
    a = member(finding(), [])
    b = member(finding(), [{"text": "legacy row without data"}], "m2")
    timed = member(finding(), [obs(T0)], "m3")
    groups, _ = group_incidents([a, b, timed], ALIAS)
    unknown = [g for g in groups if g.time_unknown]
    assert len(groups) == 2 and len(unknown) == 1 and unknown[0].size == 2
    assert unknown[0].first_seen is None


def test_incident_id_is_stable_and_separates_incidents_of_one_key() -> None:
    a = member(finding(), [obs(T0)])
    far = member(finding(), [obs(T0 + timedelta(hours=3))], "m2")
    first, _ = group_incidents([a, far], ALIAS)
    again, _ = group_incidents([far, a], ALIAS)
    assert {g.incident_id for g in first} == {g.incident_id for g in again}
    assert len({g.incident_id for g in first}) == 2


def test_review_of_one_member_is_shown_on_the_incident_and_confirmed_beats_others() -> None:
    benign = {"verdict": "benign", "reviewer": "human:a", "created_at": "2026-11-20T12:00:00Z"}
    confirmed = {
        "verdict": "confirmed",
        "reviewer": "human:b",
        "created_at": "2026-11-20T11:00:00Z",
    }
    a = member(finding("LSASS dump"), [obs(T0)], "m1", review=benign)
    b = member(
        finding("Credential theft", entities=("ws-01", "lsass.dmp", "extra")), [obs(T0)], "m2"
    )
    c = member(finding("Another wording", entities=("ws-01", "lsass.dmp", "x2")), [obs(T0)], "m3",
               review=confirmed)  # fmt: skip
    [group], _ = group_incidents([a, b, c], ALIAS)
    assert group.review is not None and group.review["verdict"] == "confirmed"
    assert group.review["finding_id"] == c.id
    # display only: the member without its own review keeps None, nothing is copied
    assert [f["review"] for f in group.findings if f["id"] == b.id] == [None]
    assert finding_match_key(a.props) != finding_match_key(b.props)  # different match keys
    [only], _ = group_incidents([a, b], ALIAS)
    assert only.review is not None and only.review["verdict"] == "benign"


def test_severity_techniques_and_emulation_aggregate() -> None:
    a = member(finding(severity="medium", techniques=("T1003.001",)), [obs(T0)], "m1")
    b = member(finding(severity="critical", techniques=("T1003.002",)), [obs(T0)], "m2")
    a.traces = [{"kind": "atomic_convention", "match": "T1003_x"}]
    b.traces = [{"kind": "atomic_convention", "match": "t1003_X"}]
    a.emulation_context = [{"action_id": "a1"}]
    b.emulation_context = [{"action_id": "a1"}, {"action_id": "a2"}]
    [g], _ = group_incidents([a, b], ALIAS)
    assert g.severity == "critical" and g.techniques == ["T1003.001", "T1003.002"]
    assert len(g.emulation["traces"]) == 1 and len(g.emulation["from_actions"]) == 2


def test_grouping_many_findings_is_fast() -> None:
    import time

    items = [
        member(finding(entities=(f"h-{i % 40}", f"f{i % 7}.dmp")), [obs(T0 + timedelta(minutes=i))])
        for i in range(2000)
    ]
    start = time.perf_counter()
    group_incidents(items, ALIAS)
    assert time.perf_counter() - start < 2.0


def test_headline_counts_incidents_first_then_findings_and_missions() -> None:
    members = [
        member(finding("a", severity="critical"), [obs(T0)], "m1", operation="op"),
        member(
            finding("b", severity="high", entities=("ws-01", "lsass.dmp", "q")), [obs(T0)], "m2"
        ),
        member(
            finding("c", techniques=("T1059.001",), entities=("dc-01", "x.ps1")), [obs(T0)], "m3"
        ),
    ]
    groups, _ = group_incidents(members, ALIAS)
    text = incident_headline(groups, "id-op")
    assert text == "2 incydenty, w tym 1 krytyczny, 1 wysoki; łącznie 3 ustalenia w 3 misjach", text
    assert incident_headline(groups[:1], "id-op", ungrouped=2).endswith(
        "bez techniki ATT&CK (poza grupowaniem)"
    )


# ---------------------------------------------------------------- emulation traces


@pytest.mark.parametrize(
    ("text", "kind", "match"),
    [
        ("dropped C:\\Users\\x\\AppData\\Local\\Temp\\ogar-" + "a1" * 16 + ".cmd", "ogar_runner",
         "ogar-" + "a1" * 16 + ".cmd"),
        ("net user T1136.001_CMD /add", "atomic_convention", "T1136.001_CMD"),
        ("schtasks /create /tn T1053.005-Test", "atomic_convention", "T1053.005-Test"),
        ("file C:\\AtomicRedTeam\\atomics\\T1003.001\\src", "atomic_convention", "AtomicRedTeam"),
        ("/opt/atomic-red-team/x", "atomic_convention", "atomic-red-team"),
        ("C:\\atomics\\T1059.001\\bin", "atomic_convention", "\\atomics\\T1059"),
        ("PathToAtomicsFolder\\..\\ExternalPayloads\\a.exe", "atomic_convention", "ExternalPayloads"),
        ("task name was 'Atomic task'", "atomic_convention", "Atomic task"),
        ("output of Atomic Test #1", "atomic_convention", "Atomic Test"),
        ("powershell Invoke-AtomicTest T1003", "atomic_convention", "Invoke-AtomicTest"),
    ],
)  # fmt: skip
def test_traces_positive(text: str, kind: str, match: str) -> None:
    found = emulation_traces([text])
    assert any(t.kind == kind and match.lower() in t.match.lower() for t in found), found


@pytest.mark.parametrize(
    "text",
    [
        "report-2026.cmd in %TEMP%",
        "ogar-1234.cmd",  # not 32 hex
        "ogar-" + "g" * 32 + ".cmd",  # not hex
        "myogar-" + "a" * 32 + ".cmd",  # no boundary
        "account t1000 logged on",
        "T1003 style activity, T1003-style, T1003-based",  # technique ids in prose
        "T1003",
        "C:\\Program Files\\atomicity\\run.exe and subatomic particles, atomically",
        "an atomic test of the hypothesis",  # lower-case prose
        "Atomic Testing Ltd",
        "C:\\atomics\\notes.txt",
        "powershell -EncodedCommand SQBFAFgA",  # the generic wrapper must not match
        "cmd.exe /c whoami",
    ],
)
def test_traces_negative(text: str) -> None:
    assert emulation_traces([text]) == [], text


def test_traces_are_deduplicated_and_bounded() -> None:
    texts = ["T1136.001_CMD and t1136.001_cmd? T1136.001_CMD"] + [f"T1000_x{i}" for i in range(30)]
    found = emulation_traces(texts)
    assert len(found) == 10
    assert sum(1 for t in found if t.match == "T1136.001_CMD") == 1


def test_finding_texts_cover_data_values() -> None:
    props = {"title": "t", "description": "d", "entities": ["e1"]}
    observations = [
        {
            "text": "o",
            "data_line": "DATA x",
            "data": {"columns": [{"name": "user.name", "top": [["T1136.001_CMD", 3]]}]},
        }
    ]
    assert any("T1136.001_CMD" in t for t in finding_texts(props, observations))
    assert emulation_traces(finding_texts(props, observations))


def _test(technique: str, **arguments: str) -> AtomicTest:
    return AtomicTest(
        technique_id=technique, name="n", guid=str(uuid.uuid4()), platforms=["windows"],
        executor="powershell", command="x", arguments=arguments,
    )  # fmt: skip


def test_atomic_bundle_index_is_conservative() -> None:
    tests = [
        _test(
            "T1003.001",
            dump="C:\\Windows\\Temp\\art_lsass_dump.dmp",
            tool="procdump.exe",  # generic
            word="password",  # plain word
            short="a_b.exe",  # too short
            number="12345678",
            url="http://203.0.113.7/beacon_check",
        ),
        _test("T1059.001", payload="art_lsass_dump.dmp", domain="t.example-tunnel.test"),
        _test("T1136.001", user="atomic_user_01", cmd="cmd.exe"),
    ]
    index = build_atomic_index(tests)
    # art_lsass_dump.dmp belongs to two techniques: dropped
    assert "art_lsass_dump.dmp" not in index.literals
    assert index.literals == {"t.example-tunnel.test": "T1059.001", "atomic_user_01": "T1136.001"}
    found = emulation_traces(
        ["net user ATOMIC_USER_01 /add", "nslookup x.t.example-tunnel.test"], index
    )
    assert [(t.kind, t.technique_id) for t in found if t.kind == "atomic_bundle"] == [
        ("atomic_bundle", "T1136.001")
    ]
    assert emulation_traces(["xatomic_user_012", "atomic_user_01x"], index) == []
    assert emulation_traces(["anything"], AtomicIndex()) == []


def test_builtin_bundle_index_builds() -> None:
    index = build_atomic_index(load_tests(None))
    assert "t.example-tunnel.test" in index.literals


def test_a_specific_artifact_joins_findings_with_different_host_lists_and_extra_techniques() -> (
    None
):
    """Seen on the pilot: one LSASS dump described by several missions, each with its own host
    list and extra techniques. The same file on a shared host in a shared family is one event."""
    a = member(finding(entities=("ws-01", "C:\\Temp\\lsass-comsvcs.dmp")), [obs(T0)])
    b = member(
        finding(
            techniques=("T1003.001", "T1059.001"),
            entities=("ws-01", "dc-01", "lsass-comsvcs.dmp"),
        ),
        [obs(T0 + timedelta(minutes=2))],
        "m2",
    )
    groups, _ = group_incidents([a, b], ALIAS)
    assert len(groups) == 1 and len(groups[0].findings) == 2
    # a process name is too common to join findings whose host lists differ
    c = member(finding(techniques=("T1053.005",), entities=("ws-01", "cmd.exe")), [obs(T0)])
    d = member(
        finding(techniques=("T1053.005",), entities=("ws-01", "dc-01", "cmd.exe")),
        [obs(T0)],
        "m2",
    )
    assert len(group_incidents([c, d], ALIAS)[0]) == 2
    # the same file on hosts that do not overlap stays apart
    e = member(finding(entities=("dc-01", "lsass-comsvcs.dmp")), [obs(T0)], "m3")
    assert len(group_incidents([a, e], ALIAS)[0]) == 2
