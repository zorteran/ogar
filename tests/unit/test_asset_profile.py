"""Per-asset behaviour profile: computed by code on the in-memory backend, compared by a pure
function, and offered to workers as the ``asset_profile`` tool (ES|QL and search paths)."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from datetime import timedelta

import pytest

from ogar.agents.loop import ToolError
from ogar.agents.worker_tools import (
    ASSET_PROFILE_MAX_CHARS,
    AssetProfileArgs,
    build_worker_tools,
)
from ogar.dco.asset_profile import (
    compare_profiles,
    compute_asset_profile,
    load_profile,
    normalize_entity,
)
from ogar.domain.models import TimeRange
from ogar.graphs import store
from ogar.graphs.kinds import AssetProfile, Graph
from ogar.services.query import SourceError
from tests.conftest import T0, ts
from tests.unit.test_search_path import Env, make_env  # noqa: F401  (fixture)

MakeEnv = Callable[..., Awaitable[Env]]
FIRST_MINUTE = TimeRange(start=T0, end=T0 + timedelta(minutes=1))
CONN = "logs-zeek.connection-default"


def profile(
    sources: dict[str, dict[str, list[tuple[str, int]]]],
    *,
    label: str = "reference",
    truncated: list[str] | None = None,
    skipped: dict[str, str] | None = None,
) -> AssetProfile:
    return AssetProfile(
        entity="10.0.0.5",
        entity_kind="ip",
        label=label,
        window_from="2026-11-01T00:00:00+00:00",
        window_to="2026-11-02T00:00:00+00:00",
        computed_at="2026-11-02T00:00:00+00:00",
        sources=sources,
        truncated=truncated or [],
        skipped=skipped or {},
    )


def many_ports(count: int) -> list[dict[str, object]]:
    return [
        {
            "@timestamp": ts(1),
            "event.dataset": "zeek.connection",
            "source.ip": "10.77.0.1",
            "destination.ip": f"203.0.113.{i % 5}",
            "destination.port": 1000 + i,
        }
        for i in range(count)
    ]


# ------------------------------------------------------------------ entity


def test_entity_kind_is_derived_from_the_value() -> None:
    assert normalize_entity(" 10.0.0.5 ") == ("10.0.0.5", "ip")
    assert normalize_entity("2001:DB8:0:0:0:0:0:1") == ("2001:db8::1", "ip")
    assert normalize_entity("ws-01.corp.example") == ("ws-01.corp.example", "host")
    for bad in ("", "a b", 'x"; DROP', "10.0.0.5/24"):
        with pytest.raises(ValueError):
            normalize_entity(bad)


# ------------------------------------------------------------------ compute


async def test_compute_ip_profile_is_stored_and_loadable(make_env: MakeEnv) -> None:  # noqa: F811
    env = await make_env()
    result = await compute_asset_profile(env.deps, env.operation, "10.0.0.5")
    (facets,) = result.sources.values()
    assert facets["out_ports"] == [("443", 10)]
    assert dict(facets["out_destinations"]) == {"203.0.113.7": 5, "198.51.100.9": 5}
    assert facets["in_ports"] == [] and facets["in_sources"] == []
    assert result.skipped == {} and result.truncated == []
    assert len(result.ledger_ids) == 5
    stored = await load_profile(env.deps, env.operation, " 10.0.0.5 ")
    assert stored is not None and stored.sources == result.sources
    assert await load_profile(env.deps, env.operation, "10.0.0.5", "other") is None
    async with env.sessions() as session:
        (node,) = await store.nodes(
            session, graph=Graph.ENV, scope=str(env.operation.id), kind="asset_profile"
        )
    assert node.dedup_key == "10.0.0.5|reference"


async def test_compute_remote_ip_profile_has_dns_names(make_env: MakeEnv) -> None:  # noqa: F811
    env = await make_env()
    result = await compute_asset_profile(env.deps, env.operation, "10.9.0.5")
    (facets,) = result.sources.values()
    assert len(facets["dns_names"]) == 12
    assert facets["out_ports"] == [("443", 6)]


async def test_compute_host_profile_skips_facets_whose_fields_are_missing(
    make_env: MakeEnv,  # noqa: F811
) -> None:
    env = await make_env()
    result = await compute_asset_profile(env.deps, env.operation, "ws-01", label="Ref")
    (src,) = result.sources
    facets = result.sources[src]
    assert dict(facets["processes"]) == {
        "powershell.exe": 4,
        "cmd.exe": 1,
        "whoami.exe": 1,
        "calc.exe": 1,
    }
    assert result.skipped[f"{src}/parent_processes"] == "fields not present: process.parent.name"
    assert result.skipped[f"{src}/users"] == "fields not present: user.name"
    assert "parent_processes" not in facets and "users" not in facets
    assert result.entity_kind == "host" and result.label == "Ref"
    assert await load_profile(env.deps, env.operation, "ws-01", "ref") is not None


async def test_a_facet_that_returned_the_row_limit_is_marked_truncated(
    make_env: MakeEnv,  # noqa: F811
) -> None:
    env = await make_env()
    env.backend.indices[CONN] += many_ports(250)  # type: ignore[arg-type]
    result = await compute_asset_profile(env.deps, env.operation, "10.77.0.1")
    (src,) = result.sources
    assert result.truncated == [f"{src}/out_ports"]
    assert len(result.sources[src]["out_ports"]) == 200
    assert len(result.sources[src]["out_destinations"]) == 5


async def test_unknown_source_is_refused(make_env: MakeEnv) -> None:  # noqa: F811
    env = await make_env()
    with pytest.raises(SourceError):
        await compute_asset_profile(env.deps, env.operation, "10.0.0.5", sources=["ghost"])


# ------------------------------------------------------------------ compare


def test_compare_reports_new_and_gone_keys_highest_count_first() -> None:
    ref = profile({"s": {"out_ports": [("443", 50), ("22", 3), ("80", 1)]}})
    cur = profile(
        {"s": {"out_ports": [("443", 40), ("4444", 12), ("8080", 2), ("9001", 7)]}}, label="cur"
    )
    diff = compare_profiles(ref, cur)
    (facet,) = diff.facets
    assert facet.new == [("4444", 12), ("9001", 7), ("8080", 2)]
    assert facet.gone == [("22", 3), ("80", 1)]
    assert facet.possibly_new == [] and diff.uncertain == {} and diff.not_compared == {}
    assert (facet.keys_now, facet.keys_reference) == (4, 3)


def test_compare_a_truncated_reference_cannot_prove_a_key_is_new() -> None:
    ref = profile({"s": {"out_ports": [("443", 50)]}}, truncated=["s/out_ports"])
    cur = profile({"s": {"out_ports": [("443", 40), ("4444", 12)]}})
    diff = compare_profiles(ref, cur)
    (facet,) = diff.facets
    assert facet.new == [] and facet.possibly_new == [("4444", 12)]
    assert "reference list is cut" in diff.uncertain["s/out_ports"]


def test_compare_a_truncated_current_list_does_not_claim_gone() -> None:
    ref = profile({"s": {"out_ports": [("443", 50), ("22", 3)]}})
    cur = profile({"s": {"out_ports": [("443", 40), ("4444", 12)]}}, truncated=["s/out_ports"])
    diff = compare_profiles(ref, cur)
    (facet,) = diff.facets
    assert facet.new == [("4444", 12)] and facet.gone == []
    assert "not proven gone" in diff.uncertain["s/out_ports"]


def test_compare_an_incomplete_reference_is_uncertain_too() -> None:
    ref = profile({"s": {"out_ports": [("443", 50)]}}, skipped={"s/out_ports:incomplete": "x"})
    cur = profile({"s": {"out_ports": [("443", 40), ("4444", 12)]}})
    diff = compare_profiles(ref, cur)
    assert diff.facets[0].possibly_new == [("4444", 12)]
    assert "incomplete" in diff.uncertain["s/out_ports"]


def test_compare_lists_what_it_could_not_compare_with_the_reason() -> None:
    ref = profile(
        {"s": {"out_ports": [("443", 5)]}, "only-ref": {"out_ports": [("1", 1)]}},
        skipped={"s/in_ports": "fields not present: destination.port"},
    )
    cur = profile(
        {"s": {"out_ports": [("443", 5)], "in_sources": [("1.1.1.1", 2)]}, "only-cur": {}},
        skipped={"s/in_ports": "query rejected: budget"},
    )
    diff = compare_profiles(ref, cur)
    assert [f.facet for f in diff.facets] == ["out_ports"]
    assert diff.not_compared["s/in_ports"] == "reference: fields not present: destination.port"
    assert diff.not_compared["s/in_sources"] == "reference: not in the reference profile"
    assert diff.not_compared["only-ref/*"].startswith("current: ")
    assert diff.not_compared["only-cur/*"].startswith("reference: ")


async def test_compare_a_narrow_reference_with_a_wider_window(
    make_env: MakeEnv,  # noqa: F811
) -> None:
    env = await make_env()
    ref = await compute_asset_profile(env.deps, env.operation, "10.0.0.5", window=FIRST_MINUTE)
    cur = await compute_asset_profile(env.deps, env.operation, "10.0.0.5", label="current")
    (facet,) = [f for f in compare_profiles(ref, cur).facets if f.facet == "out_destinations"]
    assert facet.new == [("203.0.113.7", 5)] and facet.gone == []


# ------------------------------------------------------------------ worker tool


async def test_tool_is_only_on_the_network_and_host_profiles(
    make_env: MakeEnv,  # noqa: F811
) -> None:
    env = await make_env()
    ctx, _ = await env.worker()
    names = {p: {t.name for t in build_worker_tools(ctx, p)} for p in ("network", "host", "pcap")}
    assert "asset_profile" in names["network"] and "asset_profile" in names["host"]
    assert "asset_profile" not in names["pcap"]


async def test_tool_without_a_reference_describes_but_never_says_new(
    make_env: MakeEnv,  # noqa: F811
) -> None:
    env = await make_env()
    ctx, tools = await env.worker()
    out = await tools["asset_profile"].handler(AssetProfileArgs(entity="10.0.0.5"))
    print(out)
    lines = out.splitlines()
    assert lines[0].startswith("ledger_id: ")
    assert "out_ports: 1 keys, top: 443 x10" in out
    assert lines[-1] == (
        "NO REFERENCE PROFILE for 10.0.0.5: this shows what the asset did in the window, not "
        'whether it is usual. Do not call anything "new" or "normal" from it.'
    )
    assert " new " not in "\n".join(lines[1:-1]) and len(out) <= ASSET_PROFILE_MAX_CHARS
    # the cited ledger id exists, and the measured window was not stored as a reference
    cited = lines[0].split()[1]
    assert cited in {str(r.id).replace("-", "")[:8] for r in await env.ledger(ctx)}
    assert await load_profile(env.deps, env.operation, "10.0.0.5") is None
    assert await load_profile(env.deps, env.operation, "10.0.0.5", "current") is None
    async with env.sessions() as session:
        assert not await store.nodes(
            session, graph=Graph.ENV, scope=str(env.operation.id), kind="asset_profile"
        )


async def test_tool_with_a_reference_reports_what_is_new(
    make_env: MakeEnv,  # noqa: F811
) -> None:
    env = await make_env()
    await compute_asset_profile(env.deps, env.operation, "10.0.0.5", window=FIRST_MINUTE)
    _, tools = await env.worker()
    out = await tools["asset_profile"].handler(AssetProfileArgs(entity="10.0.0.5"))
    print(out)
    assert "NO REFERENCE" not in out
    assert (
        "out_destinations: 2 keys now, 1 new vs reference (window 2026-11-01T00:00..2026-11-01T00:01): "
        in out
    )
    assert "203.0.113.7 x5 [" in out
    assert "out_ports: 1 keys now, 0 new vs reference" in out
    assert len(out) <= ASSET_PROFILE_MAX_CHARS


async def test_tool_reports_skipped_facets_and_rejects_a_bad_entity(
    make_env: MakeEnv,  # noqa: F811
) -> None:
    env = await make_env()
    _, tools = await env.worker()
    out = await tools["asset_profile"].handler(AssetProfileArgs(entity="ws-01"))
    assert "processes: 4 keys, top: powershell.exe x4" in out
    assert "fields not present: user.name" in out
    with pytest.raises(ToolError):
        await tools["asset_profile"].handler(AssetProfileArgs(entity="a b"))


async def test_tool_on_the_search_path_sends_no_esql(make_env: MakeEnv) -> None:  # noqa: F811
    env = await make_env(blocked=True)
    ctx, tools = await env.worker()
    out = await tools["asset_profile"].handler(AssetProfileArgs(entity="10.9.0.5"))
    print(out)
    assert out.splitlines()[0].startswith("ledger_id: ")
    assert "dns_names: 12 keys" in out and "out_ports: 1 keys, top: 443 x6" in out
    assert "NO REFERENCE PROFILE" in out
    esql, dsl = env.backend.sent()
    assert esql == 0 and dsl > 0
    assert {r.language for r in await env.ledger(ctx)} == {"dsl"}


async def test_tool_output_stays_within_the_size_limit(
    make_env: MakeEnv,  # noqa: F811
) -> None:
    env = await make_env()
    env.backend.indices[CONN] += many_ports(250)  # type: ignore[arg-type]
    _, tools = await env.worker()
    out = await tools["asset_profile"].handler(AssetProfileArgs(entity="10.77.0.1"))
    assert len(out) <= ASSET_PROFILE_MAX_CHARS
    assert "TRUNCATED" in out and out.splitlines()[-1].startswith("NO REFERENCE PROFILE")
