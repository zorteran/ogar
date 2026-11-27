"""Per-asset behaviour profile: what is normal for one host or address, and its comparison with a
later window.

Same shape as the environment-wide baseline (``ogar.dco.baseline``): every facet is one guarded,
ledgered aggregation (count per key) run on each in-scope source on its own; a facet that cannot
be answered is skipped with the reason, never dropped silently. The comparison is a pure
function. Nothing here asks a model anything: the profile says what the asset did in a window,
and only a stored ``reference`` profile makes "new" a meaningful word.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel

from ogar.agents.deps import Deps
from ogar.analytics.query_builder import BuildError, EventQuery, Filter, render_esql
from ogar.backends.base import BackendError
from ogar.domain.models import Actor, Operation, QueryContext, TimeRange
from ogar.graphs import store
from ogar.graphs.kinds import AssetProfile, Graph, asset_profile_key
from ogar.hunt.service import short
from ogar.services.query import SourceError

ASSET_PROFILER = Actor(type="system", id="asset-profile")
TOP = 200
_HOST = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.\-]{0,252}$")

EntityKind = Literal["ip", "host"]


def normalize_entity(value: str) -> tuple[str, EntityKind]:
    """Canonical entity and its kind (derived from the value). ``ValueError`` if it is neither
    an IP address nor a plausible host name."""
    text = value.strip()
    try:
        return str(ipaddress.ip_address(text)), "ip"
    except ValueError:
        pass
    if _HOST.match(text):
        return text, "host"
    raise ValueError(f"{value!r} is neither an IP address nor a host name")


def _facet(
    field_name: str, entity: str, group: str, *, extra: list[Filter] | None = None
) -> EventQuery:
    return EventQuery(
        filters=[Filter(field=field_name, op="eq", values=[entity]), *(extra or [])],
        group_by=[group],
        limit=TOP,
    )


def facet_queries(entity: str, kind: EntityKind) -> dict[str, EventQuery]:
    """The facets of an entity, each one grouped query (count per key), no dataset restriction."""
    if kind == "ip":
        return {
            "out_ports": _facet("source.ip", entity, "destination.port"),
            "out_destinations": _facet("source.ip", entity, "destination.ip"),
            "in_ports": _facet("destination.ip", entity, "destination.port"),
            "in_sources": _facet("destination.ip", entity, "source.ip"),
            "dns_names": _facet(
                "source.ip",
                entity,
                "dns.question.name",
                extra=[Filter(field="dns.question.name", op="exists")],
            ),
        }
    return {
        "processes": _facet("host.name", entity, "process.name"),
        "parent_processes": _facet("host.name", entity, "process.parent.name"),
        "users": _facet("host.name", entity, "user.name"),
        "out_destinations": _facet("host.name", entity, "destination.ip"),
        "out_ports": _facet("host.name", entity, "destination.port"),
    }


def _fields_of(query: EventQuery) -> list[str]:
    return list(dict.fromkeys([*(f.field for f in query.filters), *query.group_by]))


@dataclass
class Measured:
    """A freshly computed profile and the (short) ledger id of the query behind each
    ``source/facet``."""

    profile: AssetProfile
    ledger: dict[str, str] = field(default_factory=dict)


async def measure_asset(
    deps: Deps,
    operation: Operation,
    entity: str,
    ctx: QueryContext,
    *,
    label: str = "reference",
    window: TimeRange | None = None,
    sources: list[str] | None = None,
    refused: set[str] | None = None,
) -> Measured:
    """Profile of ``entity`` over ``window`` on every in-scope source (or ``sources``). Stores
    nothing; ``ctx`` decides who is asked for (and which budget pays for) the queries."""
    value, kind = normalize_entity(entity)
    scope = operation.scope
    window = window or TimeRange(start=scope.time_from, end=scope.time_to)
    profile = AssetProfile(
        entity=value,
        entity_kind=kind,
        label=label,
        window_from=window.start.isoformat(),
        window_to=window.end.isoformat(),
        computed_at=datetime.now(UTC).isoformat(),
    )
    out = Measured(profile)
    primary = deps.query.primary_of(operation)
    try:
        in_scope = deps.query.sources_for(operation)
        for name, why in deps.query.unreachable_sources(operation).items():
            profile.skipped[f"{name}/*"] = why
    except SourceError as exc:
        in_scope = [primary]
        profile.skipped["*"] = f"sources of the operation cannot be resolved: {exc}"
    wanted = in_scope
    if sources:
        unknown = [s for s in sources if s not in in_scope]
        if unknown:
            raise SourceError(
                f"source(s) {', '.join(unknown)} not in the operation scope "
                f"(in scope: {', '.join(in_scope)})"
            )
        wanted = [s for s in in_scope if s in sources]
    refused = refused if refused is not None else set()
    queries = facet_queries(value, kind)
    cap = min(TOP, scope.limits.max_rows)  # rows a facet can return at most
    for src in wanted:
        await _measure_source(deps, ctx, operation, src, queries, window, refused, cap, out)
    return out


async def _measure_source(
    deps: Deps,
    ctx: QueryContext,
    operation: Operation,
    src: str,
    queries: dict[str, EventQuery],
    window: TimeRange,
    refused: set[str],
    cap: int,
    out: Measured,
) -> None:
    profile = out.profile
    try:
        patterns = deps.query.targets_for(operation, src)
        known = await deps.query.known_fields(patterns, src)
    except (SourceError, BackendError) as exc:
        profile.skipped[f"{src}/*"] = f"could not be asked: {exc}"
        return
    targets = ", ".join(patterns)
    facets = profile.sources.setdefault(src, {})
    for name, query in queries.items():
        key = f"{src}/{name}"
        missing = [f for f in _fields_of(query) if f not in known]
        if missing:
            profile.skipped[key] = f"fields not present: {', '.join(missing)}"
            continue
        try:
            esql = render_esql(query, source=targets, fields=known, max_limit=TOP)
            outcome, _ = await deps.events.events(
                ctx,
                query,
                esql,
                source=src,
                targets=targets,
                time_range=window,
                refused=refused,
            )
        except BuildError as exc:
            profile.skipped[key] = f"cannot be built: {exc}"
            continue
        if not outcome.ok or outcome.evidence_ref is None:
            profile.skipped[key] = f"query rejected: {outcome.reason}"
            continue
        if outcome.incomplete:
            profile.skipped[f"{key}:incomplete"] = (
                f"cluster(s) {', '.join(outcome.incomplete)} did not answer fully; "
                "the counts miss them"
            )
        columns, rows = deps.query.load_rows(outcome.evidence_ref)
        idx = {c: i for i, c in enumerate(columns)}
        group = query.group_by[0]
        facets[name] = [
            (str(row[idx[group]]), int(row[idx["count"]]))
            for row in rows
            if row[idx[group]] is not None
        ]
        if len(rows) >= cap:
            profile.truncated.append(key)
        profile.ledger_ids.append(short(outcome.ledger_id))
        out.ledger[key] = short(outcome.ledger_id)


async def compute_asset_profile(
    deps: Deps,
    operation: Operation,
    entity: str,
    *,
    label: str = "reference",
    window: TimeRange | None = None,
    sources: list[str] | None = None,
    actor: Actor = ASSET_PROFILER,
) -> AssetProfile:
    """Compute the profile of ``entity`` and store it (graph ``env``, kind ``asset_profile``)."""
    ctx = QueryContext(operation=operation, actor=actor)
    profile = (
        await measure_asset(
            deps, operation, entity, ctx, label=label, window=window, sources=sources
        )
    ).profile
    async with deps.sessions() as session, session.begin():
        await store.upsert_node(
            session,
            graph=Graph.ENV,
            scope=str(operation.id),
            kind="asset_profile",
            props=profile,
            classification=operation.classification,
            actor=actor,
        )
    return profile


async def load_profile(
    deps: Deps, operation: Operation, entity: str, label: str = "reference"
) -> AssetProfile | None:
    """The stored profile of ``entity`` with this label, or ``None``."""
    value, _ = normalize_entity(entity)
    async with deps.sessions() as session:
        row = await store.find_node(
            session,
            graph=Graph.ENV,
            scope=str(operation.id),
            kind="asset_profile",
            dedup_key=asset_profile_key(value, label),
        )
        return AssetProfile.model_validate(row.props) if row is not None else None


# ------------------------------------------------------------------ comparison


class FacetDiff(BaseModel):
    source: str
    facet: str
    keys_now: int
    keys_reference: int
    #: in the current window, never in the reference (count now, highest first)
    new: list[tuple[str, int]] = []
    #: in the reference, absent now (count in the reference, highest first)
    gone: list[tuple[str, int]] = []
    #: absent from a reference list that is cut or incomplete: it cannot prove they are new
    possibly_new: list[tuple[str, int]] = []


class ProfileDiff(BaseModel):
    entity: str
    reference_label: str
    reference_window: tuple[str, str]
    current_window: tuple[str, str]
    facets: list[FacetDiff] = []
    #: "source/facet" -> why the new/gone keys of that facet are not conclusive
    uncertain: dict[str, str] = {}
    #: "source/facet" (or "source/*") -> why it could not be compared
    not_compared: dict[str, str] = {}


def _facet_names(profile: AssetProfile, src: str) -> set[str]:
    names = set(profile.sources.get(src, {}))
    names |= {
        k.split("/", 1)[1].removesuffix(":incomplete")
        for k in profile.skipped
        if k.startswith(f"{src}/") and not k.endswith("/*")
    }
    return names


def _why_missing(profile: AssetProfile, src: str, facet: str, side: str) -> str:
    if (why := profile.skipped.get(f"{src}/{facet}")) is not None:
        return f"{side}: {why}"
    if (why := profile.skipped.get(f"{src}/*")) is not None:
        return f"{side}: {why}"
    return f"{side}: not in the {side} profile"


def compare_profiles(reference: AssetProfile, current: AssetProfile) -> ProfileDiff:
    """Keys of ``current`` the reference does not have, and the reverse. Pure function.

    Absence from a list that was cut (row limit) or came back incomplete proves nothing, so such
    facets are reported under ``uncertain`` (new keys of a cut reference are only ``possibly_new``,
    ``gone`` is not claimed for a cut current list). A facet missing on either side - skipped, or
    a source only one side has - is listed under ``not_compared`` with the reason."""
    result = ProfileDiff(
        entity=current.entity,
        reference_label=reference.label,
        reference_window=(reference.window_from, reference.window_to),
        current_window=(current.window_from, current.window_to),
    )
    order = list(facet_queries(current.entity, current.entity_kind))  # display order
    all_sources = list(dict.fromkeys([*reference.sources, *current.sources]))
    for key in [*reference.skipped, *current.skipped]:  # sources that were skipped as a whole
        src = key.split("/", 1)[0]
        if key.endswith("/*") and src not in all_sources:
            all_sources.append(src)
    for src in all_sources:
        ref_src, cur_src = reference.sources.get(src), current.sources.get(src)
        if ref_src is None or cur_src is None:
            side, miss = ("reference", reference) if ref_src is None else ("current", current)
            why = miss.skipped.get(f"{src}/*", f"source {src} is not in the {side} profile")
            result.not_compared[f"{src}/*"] = f"{side}: {why}"
            continue
        for facet in sorted(
            _facet_names(reference, src) | _facet_names(current, src),
            key=lambda f: (order.index(f) if f in order else len(order), f),
        ):
            key = f"{src}/{facet}"
            if facet not in ref_src or facet not in cur_src:
                side = "reference" if facet not in ref_src else "current"
                miss = reference if facet not in ref_src else current
                result.not_compared[key] = _why_missing(miss, src, facet, side)
                continue
            before, now = dict(ref_src[facet]), dict(cur_src[facet])
            new = sorted(((k, n) for k, n in now.items() if k not in before), key=_by_count)
            gone = sorted(((k, n) for k, n in before.items() if k not in now), key=_by_count)
            diff = FacetDiff(
                source=src,
                facet=facet,
                keys_now=len(now),
                keys_reference=len(before),
                new=new,
                gone=gone,
            )
            reasons: list[str] = []
            if key in reference.truncated or f"{key}:incomplete" in reference.skipped:
                diff.possibly_new, diff.new = diff.new, []
                reasons.append(
                    "reference list is "
                    + ("cut at the row limit" if key in reference.truncated else "incomplete")
                    + ": a key absent from it is not proven new"
                )
            if key in current.truncated or f"{key}:incomplete" in current.skipped:
                diff.gone = []
                reasons.append(
                    "current list is "
                    + ("cut at the row limit" if key in current.truncated else "incomplete")
                    + ": a key absent from it is not proven gone"
                )
            if reasons:
                result.uncertain[key] = "; ".join(reasons)
            result.facets.append(diff)
    return result


def _by_count(item: tuple[str, int]) -> tuple[int, str]:
    return (-item[1], item[0])
