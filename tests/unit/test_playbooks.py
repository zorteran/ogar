"""Hunt playbooks: format and limits, loading, selection by code, rendering, worker injection."""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select as sql_select
from typer.testing import CliRunner

from ogar.agents import roles
from ogar.agents.deps import Deps
from ogar.cli.main import app
from ogar.config import Settings
from ogar.db.models import MissionEventRow
from ogar.domain.models import Operation
from ogar.hunt.service import short
from ogar.llm.client import LLMResponse, Message, ScriptedLLM, call
from ogar.playbooks import PlaybookError, load_playbooks, parse_playbook, render_playbooks, select
from ogar.playbooks.loader import LIBRARY, load_directory
from ogar.playbooks.models import MAX_BODY_CHARS, Playbook
from tests.conftest import ANALYST

QUERY = {
    "dataset": "zeek.connection",
    "filters": [{"field": "destination.port", "op": "eq", "values": ["443"]}],
    "group_by": ["destination.ip"],
    "show": ["source.ip"],
}


def skill(
    name: str = "demo",
    *,
    techniques: str = "[T1059]",
    datasets: str = "[zeek.connection]",
    profile: str = "network",
    queries: list[Any] | None = None,
    extra_body: str = "",
    description: str = "When demo applies.",
) -> str:
    blocks = "".join(
        f"```find_events\n{q if isinstance(q, str) else json.dumps(q)}\n```\n"
        for q in (queries if queries is not None else [QUERY])
    )
    return (
        f"---\nname: {name}\ndescription: {description}\nmetadata:\n  ogar:\n"
        f"    techniques: {techniques}\n    datasets: {datasets}\n    profile: {profile}\n---\n"
        f"## Look for\nBeaconing.\n\n## Queries\n{blocks}\n## Supports\nRegular intervals.\n"
        f"{extra_body}"
    )


def parse(text: str, dirname: str = "demo") -> Playbook:
    return parse_playbook(text, dirname=dirname, path=f"{dirname}/SKILL.md")


def write(root: Path, name: str, text: str) -> None:
    (root / name).mkdir(parents=True, exist_ok=True)
    (root / name / "SKILL.md").write_text(text, encoding="utf-8")


# ------------------------------------------------------------------ loader


def test_bundled_example_loads() -> None:
    result = load_playbooks()
    assert result.errors == []
    pb = next(p for p in result.playbooks if p.name == "lsass-memory-dump")
    assert pb.techniques == ["T1003.001"] and pb.profile == "host" and pb.origin == "bundled"
    assert len(pb.queries) == 2 and pb.queries[1].args.group_by == ["host.name", "process.name"]


def test_every_bundled_playbook_loads() -> None:
    found, errors = load_directory(LIBRARY, "bundled")
    assert errors == [] and found
    assert [p.name for p in found] == sorted(p.name for p in found)
    assert all(len(p.body) <= MAX_BODY_CHARS and len(p.queries) <= 4 for p in found)


def test_valid_playbook_parses_into_parts() -> None:
    pb = parse(skill())
    assert pb.name == "demo" and pb.datasets == ["zeek.connection"]
    assert pb.queries[0].args.group_by == ["destination.ip"]
    assert pb.queries[0].args.filters[0].values == ["443"]


@pytest.mark.parametrize(
    ("text", "dirname", "message"),
    [
        (skill(), "other", "must equal the directory name"),
        (skill(name="Bad_Name"), "Bad_Name", "name must match"),
        (skill(profile="cloud"), "demo", "profile"),
        (skill(techniques="[X1]"), "demo", "not an ATT&CK id"),
        (skill(techniques="[]"), "demo", "techniques"),
        (skill(datasets="[]"), "demo", "datasets"),
        (skill(description="x" * 301), "demo", "description is 301"),
        (skill(extra_body="## Pitfalls\n" + "x" * 2300), "demo", "limit is 2200"),
        (skill(queries=[QUERY] * 5), "demo", "5 find_events blocks"),
        (skill(queries=["{not json"]), "demo", "not valid JSON"),
        (skill(queries=["[1, 2]"]), "demo", "one JSON object"),
        (skill(queries=[{"filters": []}]), "demo", "not valid for find_events"),
        (
            skill(queries=[{"dataset": "a", "filters": [{"field": "f", "op": "regex"}]}]),
            "demo",
            "op",
        ),
        (skill(queries=[{"dataset": "a", "limit": 5}]), "demo", "unknown key(s) limit"),
        (
            skill(queries=[{"dataset": "a", "filters": [{"field": "f", "value": "x"}]}]),
            "demo",
            "filters[0].value",
        ),
        ("no frontmatter\n## Look for\nx", "demo", "missing YAML frontmatter"),
        (skill().replace("## Look for", "## Notes"), "demo", "must start with the section"),
        (
            skill().replace(
                "## Supports", "```find_events\n" + json.dumps(QUERY) + "\n```\n## Supports"
            ),
            "demo",
            "",
        ),
        (skill().replace("\n```\n\n## Supports", "\n\n## Supports"), "demo", "not closed"),
    ],
)
def test_loader_rejects_rule_violations(text: str, dirname: str, message: str) -> None:
    if message == "":  # a second block after "## Queries" is fine: still inside the section
        assert len(parse(text, dirname).queries) == 2
        return
    with pytest.raises(PlaybookError) as exc:
        parse(text, dirname)
    assert message in str(exc.value)
    assert f"{dirname}/SKILL.md" in str(exc.value)  # names the file


def test_query_block_outside_queries_section_is_rejected() -> None:
    text = skill(queries=[]).replace(
        "## Supports", "## Supports\n```find_events\n" + json.dumps(QUERY) + "\n```"
    )
    with pytest.raises(PlaybookError, match="outside the '## Queries' section"):
        parse(text)


def test_user_directory_overrides_bundled_and_errors_are_collected(tmp_path: Path) -> None:
    lib, user = tmp_path / "lib", tmp_path / "user"
    write(lib, "demo", skill(description="bundled one"))
    write(lib, "other", skill("other"))
    write(user, "demo", skill(description="user one"))
    write(user, "broken", skill("wrong-name"))
    (user / "empty-dir").mkdir()
    result = load_playbooks(user, library=lib)
    by_name = {p.name: p for p in result.playbooks}
    assert by_name["demo"].description == "user one" and by_name["demo"].origin == "user"
    assert by_name["other"].origin == "bundled" and "broken" not in by_name
    assert any("must equal the directory name" in e for e in result.errors)
    assert any("empty-dir" in e and "SKILL.md" in e for e in result.errors)


def test_missing_user_directory_is_an_error_not_a_crash(tmp_path: Path) -> None:
    result = load_playbooks(tmp_path / "nope")
    assert any("does not exist" in e for e in result.errors)
    assert any(p.name == "lsass-memory-dump" for p in result.playbooks)


def test_cache_follows_file_changes(tmp_path: Path) -> None:
    write(tmp_path, "demo", skill(description="one"))
    assert load_playbooks(tmp_path, library=tmp_path / "x").playbooks[0].description == "one"
    write(tmp_path, "demo", skill(description="a longer second description"))
    assert "second" in load_playbooks(tmp_path, library=tmp_path / "x").playbooks[0].description


# ------------------------------------------------------------------ selection


def pbs(*specs: tuple[str, str, str, str]) -> list[Playbook]:
    return [
        parse(skill(n, techniques=f"[{t}]", datasets=f"['{d}']", profile=p), n)
        for n, t, d, p in specs
    ]


def names(playbooks: list[Playbook]) -> list[str]:
    return [p.name for p in playbooks]


def test_select_exact_and_parent_technique_match() -> None:
    lib = pbs(
        ("parent", "T1003", "a.b", "any"),
        ("exact", "T1003.001", "a.b", "any"),
        ("sibling", "T1003.002", "a.b", "any"),
        ("child-of-hyp", "T1003.001", "a.b", "any"),
        ("unrelated", "T1059", "a.b", "any"),
    )
    assert names(select(lib, ["T1003.001"], ["a.b"], "host", 5)) == [
        "child-of-hyp",
        "exact",
        "parent",
    ]
    # the hypothesis names the parent: sub-technique playbooks match, after exact ones
    assert names(select(lib, ["T1003"], ["a.b"], "host", 5)) == [
        "parent",
        "child-of-hyp",
        "exact",
        "sibling",
    ]


def test_select_datasets_any_of_with_globs_and_case() -> None:
    lib = pbs(("g", "T1059", "windows.*", "any"), ("e", "T1059", "endpoint.events.process", "any"))
    assert names(select(lib, ["T1059"], ["Windows.Sysmon_Operational"], "host", 5)) == ["g"]
    assert names(select(lib, ["T1059"], ["zeek.dns"], "host", 5)) == []
    assert names(select(lib, ["T1059"], [], "host", 5)) == []


def test_select_profile() -> None:
    lib = pbs(
        ("h", "T1059", "a", "host"), ("n", "T1059", "a", "network"), ("x", "T1059", "a", "any")
    )
    assert names(select(lib, ["T1059"], ["a"], "host", 5)) == ["h", "x"]
    assert names(select(lib, ["T1059"], ["a"], "network", 5)) == ["n", "x"]
    assert names(select(lib, ["T1059"], ["a"], "cti", 5)) == ["x"]


def test_select_ranking_and_limit() -> None:
    wide = parse(skill("wide", datasets="['a', 'b']"), "wide")
    narrow = parse(skill("aaa-narrow", datasets="['a']"), "aaa-narrow")
    parent = parse(skill("zzz", techniques="[T1059]", datasets="['a', 'b']"), "zzz")
    got = select([narrow, parent, wide], ["T1059"], ["a", "b"], "network", 5)
    assert names(got) == ["wide", "zzz", "aaa-narrow"]  # more datasets first, then name
    assert names(select([narrow, parent, wide], ["T1059"], ["a", "b"], "network", 2)) == [
        "wide",
        "zzz",
    ]
    assert select([narrow], ["T1059"], ["a"], "network", 0) == []
    assert select([narrow], [], ["a"], "network", 3) == []


# ------------------------------------------------------------------ rendering


FIELDS = {"zeek.connection": {"destination.port", "destination.ip", "source.ip"}}


def test_render_replaces_blocks_with_one_line_each() -> None:
    pb = parse(skill())
    text, used = render_playbooks([pb], ["zeek.connection"], FIELDS)
    assert used == [pb]
    assert text.startswith(
        "PLAYBOOK demo (T1059) - analyst-written guidance; the data decides, not this text:\n"
    )
    (line,) = [ln for ln in text.splitlines() if ln.startswith("find_events ")]
    assert json.loads(line.removeprefix("find_events ")) == QUERY
    assert "```" not in text and "## Look for" in text


def test_render_drops_query_with_unknown_field_and_says_so() -> None:
    bad = {"dataset": "zeek.connection", "filters": [{"field": "no.such.field", "values": ["x"]}]}
    pb = parse(skill(queries=[QUERY, bad]))
    text, _ = render_playbooks([pb], ["zeek.connection"], FIELDS)
    assert text.count("find_events {") == 1
    assert "(query omitted: field no.such.field is not present here)" in text
    # group_by and show are checked too
    for key, field in (("group_by", "nope.a"), ("show", "nope.b")):
        pb = parse(skill(queries=[{"dataset": "zeek.connection", key: [field]}]))
        text, _ = render_playbooks([pb], ["zeek.connection"], FIELDS)
        assert f"(query omitted: field {field} is not present here)" in text


def test_render_drops_query_with_unavailable_dataset() -> None:
    other = {"dataset": "zeek.dns", "group_by": ["source.ip"]}
    pb = parse(skill(queries=[other]))
    text, _ = render_playbooks([pb], ["zeek.connection"], FIELDS)
    assert "(query omitted: dataset zeek.dns is not available here)" in text
    assert "find_events {" not in text


def test_total_cap_drops_the_lowest_ranked_playbook_whole() -> None:
    filler = "## Pitfalls\n" + "word " * 330  # ~1650 characters
    big = [parse(skill(f"pb-{i}", extra_body=filler), f"pb-{i}") for i in range(3)]
    one = len(render_playbooks(big[:1], ["zeek.connection"], FIELDS)[0])
    text, used = render_playbooks(big, ["zeek.connection"], FIELDS, max_chars=one * 2 + 5)
    assert [p.name for p in used] == ["pb-0", "pb-1"] and len(text) <= one * 2 + 5
    assert "pb-2" not in text and text.count("PLAYBOOK ") == 2
    assert text.endswith("word")  # nothing was cut inside a playbook


# ------------------------------------------------------------------ worker


@pytest.fixture
def user_playbooks(tmp_path: Path) -> Path:
    root = tmp_path / "pb"
    bad = {"dataset": "zeek.connection", "filters": [{"field": "no.such.field", "values": ["x"]}]}
    write(root, "c2-beacon", skill("c2-beacon", queries=[QUERY, bad]))
    write(root, "other-tech", skill("other-tech", techniques="[T1566]"))
    return root


async def _worker_prompt(
    deps: Deps, operation: Operation, technique_ids: list[str]
) -> tuple[str, uuid.UUID]:
    mission = await deps.hunt.create_mission(operation, title="C2", input_text="C2", actor=ANALYST)
    hyp_id, _ = await deps.hunt.add_hypothesis(
        mission.id,
        statement="beacon",
        technique_ids=technique_ids,
        data_sources=["zeek.connection"],
        actor=ANALYST,
    )
    intent_id = await deps.hunt.add_intent(
        mission.id, hypothesis_ref=short(hyp_id), description="d", profile="network", actor=ANALYST
    )
    claimed = await deps.hunt.claim_intent(mission.id)
    assert claimed is not None

    def script(messages: list[Message], tools: list[dict[str, Any]]) -> LLMResponse:
        return call("finish", outcome="nothing to report")

    deps.llm = ScriptedLLM(script)
    await roles.run_worker(deps, operation, mission.id, intent_id, claimed[1])
    assert isinstance(deps.llm, ScriptedLLM)
    return deps.llm.calls[0][1][1]["content"], mission.id


async def test_worker_user_prompt_gets_playbook_block(
    deps: Deps, operation: Operation, user_playbooks: Path
) -> None:
    deps.settings = Settings(
        language="en", api={"auth": "none"}, playbooks={"path": user_playbooks}
    )
    prompt, mission_id = await _worker_prompt(deps, operation, ["T1059.001"])  # parent match
    assert "PLAYBOOK c2-beacon (T1059) - analyst-written guidance; the data decides" in prompt
    assert "other-tech" not in prompt and "lsass" not in prompt
    assert "find_events " + json.dumps(QUERY) in prompt
    assert "(query omitted: field no.such.field is not present here)" in prompt
    assert prompt.index("FIELDS WITH DATA") < prompt.index("PLAYBOOK c2-beacon")  # after the data
    # trace: a mission event and the intent props
    async with deps.sessions() as session:
        events = (
            (
                await session.execute(
                    sql_select(MissionEventRow).where(MissionEventRow.kind == "playbook.applied")
                )
            )
            .scalars()
            .all()
        )
    (event,) = events
    assert event.payload["playbooks"] == ["c2-beacon"] and event.mission_id == mission_id
    (intent,) = (await deps.hunt.snapshot(mission_id)).of("intent")
    assert intent.props["playbooks"] == ["c2-beacon"]
    assert short(intent.id) == event.payload["intent"]


async def test_playbooks_disabled_or_no_match_means_no_block(
    deps: Deps, operation: Operation, user_playbooks: Path
) -> None:
    deps.settings = Settings(
        language="en", api={"auth": "none"}, playbooks={"path": user_playbooks, "enabled": False}
    )
    prompt, _ = await _worker_prompt(deps, operation, ["T1059"])
    assert "PLAYBOOK" not in prompt
    elsewhere = user_playbooks.parent / "pb2"
    write(elsewhere, "other-tech", skill("other-tech", techniques="[T1566]"))
    deps.settings = Settings(language="en", api={"auth": "none"}, playbooks={"path": elsewhere})
    prompt, mission_id = await _worker_prompt(deps, operation, ["T1059"])  # nothing matches
    assert "PLAYBOOK" not in prompt
    (intent,) = (await deps.hunt.snapshot(mission_id)).of("intent")
    assert intent.props["playbooks"] == []


async def test_report_lists_playbooks_of_an_intent(
    deps: Deps, operation: Operation, user_playbooks: Path
) -> None:
    from ogar.agents.reporter import build_report

    deps.settings = Settings(
        language="en", api={"auth": "none"}, playbooks={"path": user_playbooks}
    )
    _, mission_id = await _worker_prompt(deps, operation, ["T1059"])
    report = await build_report(deps, operation, mission_id)
    assert "playbooks: c2-beacon" in report


# ------------------------------------------------------------------ CLI


def _cli(*args: str, env: dict[str, str] | None = None) -> Any:
    return CliRunner().invoke(app, ["playbook", *args], env=env)


@pytest.fixture
def cli_env(tmp_path: Path) -> dict[str, str]:
    # no schema in this database: the technique-id check is skipped, the rest still runs
    return {"OGAR_DATABASE__URL": f"sqlite+aiosqlite:///{tmp_path / 'empty.db'}"}


def test_cli_check_exits_1_and_names_the_problem(tmp_path: Path, cli_env: dict[str, str]) -> None:
    root = tmp_path / "pb"
    write(root, "good", skill("good"))
    write(root, "broken", skill("broken", queries=["{nope"]))
    result = _cli("check", str(root), env=cli_env)
    assert result.exit_code == 1
    assert "broken/SKILL.md" in result.output and "not valid JSON" in result.output
    assert "good/SKILL.md" not in result.output
    assert "technique ids not checked" in result.output


def test_cli_check_ok_on_bundled_and_list_show(cli_env: dict[str, str]) -> None:
    assert _cli("check", env=cli_env).exit_code == 0
    listed = _cli("list", env=cli_env)
    assert listed.exit_code == 0 and "lsass-memory-dump\tT1003.001" in listed.output
    assert "bundled" in listed.output
    shown = _cli("show", "lsass-memory-dump", env=cli_env)
    assert shown.exit_code == 0 and "## Queries" in shown.output
    assert _cli("show", "nope", env=cli_env).exit_code == 1
