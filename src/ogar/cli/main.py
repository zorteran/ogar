"""``ogar`` command line. Thin: parse arguments, call services, print."""

from __future__ import annotations

import asyncio
import json
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any

import typer
from sqlalchemy import select

from ogar.actuator.arkime import TAG_SESSIONS
from ogar.actuator.service import ActionError
from ogar.agents import roles
from ogar.agents.deps import Deps
from ogar.agents.engine import run_mission
from ogar.agents.reporter import build_report
from ogar.attack import stix_loader
from ogar.audit import log as audit
from ogar.backends.base import BackendError, QueryLanguage, SiemBackend
from ogar.backends.registry import create_siem_backend
from ogar.config import Settings, load_settings
from ogar.db import migrate
from ogar.db.models import MissionRow, QueryLedgerRow
from ogar.db.session import SessionFactory, make_engine, make_session_factory
from ogar.discovery.job import run_discovery
from ogar.domain.models import Actor, Operation, QueryContext, Scope, TimeRange
from ogar.evals.golden import load_golden, render_table, run_golden, write_results
from ogar.evidence.store import FilesystemEvidenceStore
from ogar.graphs import store as graph_store
from ogar.graphs.kinds import Graph, Sensor
from ogar.hunt import alerts
from ogar.services import operations
from ogar.services.query import QueryService
from ogar.services.runtime import runtime

app = typer.Typer(
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_enable=False,
    help="OGAR - hunt/DE/DCO toolkit",
)
db_app = typer.Typer(no_args_is_help=True, help="Database maintenance")
op_app = typer.Typer(no_args_is_help=True, help="Operations (scope / ROE as code)")
attack_app = typer.Typer(no_args_is_help=True, help="Local ATT&CK bundle")
ledger_app = typer.Typer(no_args_is_help=True, help="Query ledger")
mission_app = typer.Typer(no_args_is_help=True, help="Hunt missions")
sensor_app = typer.Typer(no_args_is_help=True, help="Sensor visibility model")
action_app = typer.Typer(no_args_is_help=True, help="Write actions (approval gate)")
app.add_typer(db_app, name="db")
app.add_typer(op_app, name="operation")
app.add_typer(attack_app, name="attack")
app.add_typer(ledger_app, name="ledger")
app.add_typer(mission_app, name="mission")
app.add_typer(sensor_app, name="sensor")
app.add_typer(action_app, name="action")

ConfigOpt = Annotated[Path | None, typer.Option("--config", help="Path to config.yaml")]
OperationOpt = Annotated[str, typer.Option("--operation", "-o", help="Operation name or id")]


def _actor() -> Actor:
    import getpass

    return Actor(type="human", id=getpass.getuser())


def _parse_ts(value: str) -> datetime:
    ts = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return ts if ts.tzinfo else ts.replace(tzinfo=UTC)


@asynccontextmanager
async def _db(settings: Settings) -> AsyncIterator[SessionFactory]:
    engine = make_engine(settings.database.url)
    try:
        yield make_session_factory(engine)
    finally:
        await engine.dispose()


def _run[T](coro_fn: Callable[[], Awaitable[T]]) -> T:
    async def wrapper() -> T:
        return await coro_fn()

    try:
        return asyncio.run(wrapper())
    except BackendError as exc:
        raise _fail(f"backend error: {exc}") from exc
    except operations.OperationNotFoundError as exc:
        raise _fail(f"operation not found: {exc}") from exc
    except OSError as exc:
        raise _fail(f"connection error: {exc}") from exc


def _fail(message: str) -> typer.Exit:
    typer.secho(message, fg=typer.colors.RED, err=True)
    return typer.Exit(code=1)


def _echo_json(data: Any) -> None:
    typer.echo(json.dumps(data, indent=2, ensure_ascii=False, default=str))


@db_app.command("upgrade")
def db_upgrade(config: ConfigOpt = None) -> None:
    """Apply database migrations."""
    migrate.upgrade(load_settings(config).database.url)
    typer.echo("database is at head")


@op_app.command("create")
def operation_create(
    name: Annotated[str, typer.Option("--name")],
    index_pattern: Annotated[list[str], typer.Option("--index-pattern", "-i")],
    time_from: Annotated[str, typer.Option("--from", help="ISO 8601")],
    time_to: Annotated[str, typer.Option("--to", help="ISO 8601")],
    classification: Annotated[str | None, typer.Option("--classification")] = None,
    team: Annotated[str | None, typer.Option("--team")] = None,
    allow_action: Annotated[
        list[str] | None, typer.Option("--allow-action", help="Write action kind to permit")
    ] = None,
    config: ConfigOpt = None,
) -> None:
    """Create an operation with its scope."""
    settings = load_settings(config)

    async def go() -> None:
        scope = Scope(
            index_patterns=index_pattern,
            time_from=_parse_ts(time_from),
            time_to=_parse_ts(time_to),
            allowed_actions=allow_action or [],
        )
        async with _db(settings) as sessions, sessions() as session, session.begin():
            op = await operations.create_operation(
                session,
                name=name,
                scope=scope,
                classification=classification or settings.classification.default,
                classifications=settings.classification,
                actor=_actor(),
                team=team,
            )
        typer.echo(f"operation {op.name} created: {op.id}")

    try:
        _run(go)
    except ValueError as exc:
        raise _fail(f"invalid operation: {exc}") from exc


@op_app.command("list")
def operation_list(config: ConfigOpt = None) -> None:
    settings = load_settings(config)

    async def go() -> None:
        async with _db(settings) as sessions, sessions() as session:
            for op in await operations.list_operations(session):
                typer.echo(
                    f"{op.id}  {op.name}  [{op.classification}]  phase={op.phase.value}  "
                    f"indices={','.join(op.scope.index_patterns)}  "
                    f"window={op.scope.time_from.isoformat()}..{op.scope.time_to.isoformat()}"
                )

    _run(go)


@attack_app.command("load")
def attack_load(bundle: Path, config: ConfigOpt = None) -> None:
    """Load a local ATT&CK STIX bundle into the threat graph."""
    settings = load_settings(config)

    async def go() -> None:
        async with _db(settings) as sessions, sessions() as session, session.begin():
            stats = await stix_loader.load_bundle(
                session, bundle, classification=settings.classification.levels[0], actor=_actor()
            )
        _echo_json(stats.__dict__)

    _run(go)


@attack_app.command("check")
def attack_check(technique_id: str, config: ConfigOpt = None) -> None:
    """Validate a technique ID against the local bundle."""
    settings = load_settings(config)

    async def go() -> None:
        async with _db(settings) as sessions, sessions() as session:
            status = await stix_loader.validate_technique_id(session, technique_id)
        typer.echo(f"{technique_id}: {status.value}")
        if status is not stix_loader.TechniqueStatus.VALID:
            raise typer.Exit(code=1)

    _run(go)


async def _with_backend[T](
    settings: Settings, fn: Callable[[SessionFactory, SiemBackend], Awaitable[T]]
) -> T:
    backend = create_siem_backend(settings)
    try:
        async with _db(settings) as sessions:
            return await fn(sessions, backend)
    finally:
        await backend.aclose()


@app.command()
def discover(operation: OperationOpt, config: ConfigOpt = None) -> None:
    """Discover data sources, fields, sensors and rules inside the operation scope."""
    settings = load_settings(config)

    async def go(sessions: SessionFactory, backend: SiemBackend) -> None:
        async with sessions() as session:
            op = await operations.get_operation(session, operation)
        summary = await run_discovery(sessions, backend, op, actor=_actor())
        _echo_json(summary.model_dump())
        async with sessions() as session:
            for kind in ("data_source", "sensor"):
                for node in await graph_store.nodes(
                    session, graph=Graph.ENV, scope=str(op.id), kind=kind
                ):
                    typer.echo(f"{kind:12} {node.dedup_key:40} {json.dumps(node.props)}")

    _run(lambda: _with_backend(settings, go))


@app.command()
def query(
    operation: OperationOpt,
    esql: Annotated[str | None, typer.Option("--esql", help="ES|QL text")] = None,
    eql: Annotated[str | None, typer.Option("--eql", help="EQL text (needs --target)")] = None,
    target: Annotated[str | None, typer.Option("--target", help="Index target for EQL")] = None,
    time_from: Annotated[str | None, typer.Option("--from")] = None,
    time_to: Annotated[str | None, typer.Option("--to")] = None,
    max_rows: Annotated[int | None, typer.Option("--max-rows")] = None,
    config: ConfigOpt = None,
) -> None:
    """Run one query through the guard. Prints a summary, never the raw result."""
    if (esql is None) == (eql is None):
        raise _fail("give exactly one of --esql / --eql")
    settings = load_settings(config)
    language = QueryLanguage.ESQL if esql is not None else QueryLanguage.EQL
    text = esql if esql is not None else eql
    assert text is not None

    async def go(sessions: SessionFactory, backend: SiemBackend) -> int:
        async with sessions() as session:
            op = await operations.get_operation(session, operation)
        window = None
        if time_from or time_to:
            window = TimeRange(
                start=_parse_ts(time_from) if time_from else op.scope.time_from,
                end=_parse_ts(time_to) if time_to else op.scope.time_to,
            )
        service = QueryService(sessions, backend, FilesystemEvidenceStore(settings.evidence.root))
        outcome = await service.run(
            QueryContext(operation=op, actor=_actor()),
            language=language,
            text=text,
            time_range=window,
            target=target,
            max_rows=max_rows,
        )
        _echo_json(outcome.model_dump(mode="json"))
        return 0 if outcome.ok else 2

    code = _run(lambda: _with_backend(settings, go))
    if code:
        raise typer.Exit(code=code)


@ledger_app.command("list")
def ledger_list(
    operation: OperationOpt,
    limit: Annotated[int, typer.Option("--limit")] = 20,
    config: ConfigOpt = None,
) -> None:
    settings = load_settings(config)

    async def go() -> None:
        async with _db(settings) as sessions, sessions() as session:
            op = await operations.get_operation(session, operation)
            rows = (
                await session.execute(
                    select(QueryLedgerRow)
                    .where(QueryLedgerRow.operation_id == op.id)
                    .order_by(QueryLedgerRow.created_at.desc())
                    .limit(limit)
                )
            ).scalars()
            for row in rows:
                typer.echo(
                    f"{row.created_at:%Y-%m-%d %H:%M:%S}  {row.status:20} {row.language:9} "
                    f"hits={row.hit_count!s:6} evidence={(row.evidence_ref or '-')[:12]}  "
                    f"{' '.join(row.query_text.split())[:80]}"
                    + (f"\n    reason: {row.reject_reason}" if row.reject_reason else "")
                )

    _run(go)


async def _run_mission(
    deps: Deps, op: Operation, title: str, input_text: str, input_kind: str, out: Path | None
) -> None:
    mission = await deps.hunt.create_mission(
        op, title=title, input_text=input_text, input_kind=input_kind, actor=_actor()
    )
    typer.echo(f"mission {mission.id}")
    await roles.run_intake(deps, op, mission.id)
    for hyp in (await deps.hunt.snapshot(mission.id)).of("hypothesis"):
        typer.echo(f"  hypothesis [{hyp.props['status']}] {hyp.props['statement']}")
    run = await run_mission(deps, op, mission.id)
    report = await build_report(deps, op, mission.id)
    target = out or Path("var/reports") / f"{mission.id}.md"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(report, encoding="utf-8")
    typer.echo(
        f"closed: wakes={run.planner_wakes} intents={run.intents_run} "
        f"tokens={run.prompt_tokens}+{run.completion_tokens} "
        f"invalid_tool_calls={run.invalid_tool_calls} forced_close={run.forced_close}"
    )
    for error in run.errors:
        typer.secho(f"  error: {error}", fg=typer.colors.RED)
    typer.echo(f"report: {target}")


@mission_app.command("run")
def mission_run(
    operation: OperationOpt,
    input_text: Annotated[str, typer.Option("--input", "-m", help="Hypothesis, technique, CTI…")],
    title: Annotated[str | None, typer.Option("--title")] = None,
    out: Annotated[Path | None, typer.Option("--out", help="Write the report here")] = None,
    config: ConfigOpt = None,
) -> None:
    """Create a mission and run it to a report: intake -> planner/workers -> PEAK report."""
    settings = load_settings(config)

    async def go() -> None:
        async with runtime(settings) as deps:
            async with deps.sessions() as session:
                op = await operations.get_operation(session, operation)
            await _run_mission(deps, op, title or input_text[:80], input_text, "text", out)

    _run(go)


@mission_app.command("from-alert")
def mission_from_alert(
    operation: OperationOpt,
    signature: Annotated[str | None, typer.Option("--signature", "-s")] = None,
    out: Annotated[Path | None, typer.Option("--out")] = None,
    config: ConfigOpt = None,
) -> None:
    """Start a mission from an alert signature (no --signature: list signatures seen)."""
    settings = load_settings(config)

    async def go() -> None:
        async with runtime(settings) as deps:
            async with deps.sessions() as session:
                op = await operations.get_operation(session, operation)
            try:
                if signature is None:
                    for name, count in await alerts.list_signatures(deps.query, op):
                        typer.echo(f"{count:>7}  {name}")
                    return
                text = await alerts.alert_mission_input(deps.query, op, signature)
            except alerts.AlertError as exc:
                raise _fail(str(exc)) from exc
            typer.echo(text)
            await _run_mission(deps, op, f"Alert: {signature}"[:120], text, "alert", out)

    _run(go)


@mission_app.command("list")
def mission_list(operation: OperationOpt, config: ConfigOpt = None) -> None:
    settings = load_settings(config)

    async def go() -> None:
        async with _db(settings) as sessions, sessions() as session:
            op = await operations.get_operation(session, operation)
            rows = (
                await session.execute(
                    select(MissionRow)
                    .where(MissionRow.operation_id == op.id)
                    .order_by(MissionRow.created_at)
                )
            ).scalars()
            for row in rows:
                typer.echo(f"{row.id}  {row.status:8} {row.title}")

    _run(go)


@app.command("eval")
def eval_run(
    operation: OperationOpt,
    golden: Annotated[Path, typer.Option("--golden")] = Path("evals/golden_hunts.yaml"),
    only: Annotated[
        list[str] | None, typer.Option("--only", help="Run only these hunt ids")
    ] = None,
    config: ConfigOpt = None,
) -> None:
    """Run golden hunts end to end and print the metrics."""
    settings = load_settings(config)
    hunts = [h for h in load_golden(golden) if not only or h.id in only]

    async def go() -> bool:
        scores = []
        async with runtime(settings) as deps:
            async with deps.sessions() as session:
                op = await operations.get_operation(session, operation)
            for hunt in hunts:
                typer.echo(f"running {hunt.id} ...")
                scores.append(await run_golden(deps, op, hunt))
                typer.echo(f"  -> {'PASS' if scores[-1].passed else 'FAIL'} {scores[-1].verdicts}")
        typer.echo(render_table(scores))
        path = write_results(scores, Path("var/evals"), settings.llm.model_for("worker"))
        typer.echo(f"results: {path}")
        return all(s.passed for s in scores)

    if not _run(go):
        raise typer.Exit(code=1)


@action_app.command("list")
def action_list(operation: OperationOpt, config: ConfigOpt = None) -> None:
    """Write actions waiting for (or past) a human decision."""
    settings = load_settings(config)

    async def go() -> None:
        async with runtime(settings) as deps:
            async with deps.sessions() as session:
                op = await operations.get_operation(session, operation)
            assert deps.actuator is not None
            typer.echo(
                f"allowed in this operation: {', '.join(op.scope.allowed_actions) or 'none'}"
            )
            for row in await deps.actuator.list(op.id):
                typer.echo(
                    f"{row.id}  {row.status:9} {row.kind:22} {row.summary}"
                    + (f"\n    result: {json.dumps(row.result)[:300]}" if row.result else "")
                )

    _run(go)


@action_app.command("tag-sessions")
def action_tag_sessions(
    operation: OperationOpt,
    mission: Annotated[str, typer.Option("--mission", help="Mission id")],
    config: ConfigOpt = None,
) -> None:
    """Request tagging, in Arkime, of every session the mission's observations point at."""
    settings = load_settings(config)

    async def go() -> None:
        async with runtime(settings) as deps:
            async with deps.sessions() as session:
                op = await operations.get_operation(session, operation)
            mission_id = uuid.UUID(mission)
            snapshot = await deps.hunt.snapshot(mission_id)
            ids = sorted(
                {
                    ref["arkime_id"]
                    for obs in snapshot.of("observation")
                    for ref in obs.props.get("net_session_refs", [])
                    if ref.get("arkime_id")
                }
            )
            if not ids:
                raise _fail("this mission references no Arkime sessions")
            assert deps.actuator is not None
            tag = f"ogar-mission-{mission_id.hex[:8]}"
            try:
                row = await deps.actuator.request(
                    op,
                    kind=TAG_SESSIONS,
                    summary=f"Tag {len(ids)} Arkime session(s) with {tag}",
                    params={"session_ids": ids, "tags": [tag]},
                    actor=_actor(),
                    mission_id=mission_id,
                )
            except ActionError as exc:
                raise _fail(str(exc)) from exc
            typer.echo(f"requested {row.id} (pending approval): {row.summary}")

    _run(go)


def _decide(operation: str, action_id: str, approve: bool, config: Path | None) -> None:
    settings = load_settings(config)

    async def go() -> None:
        async with runtime(settings) as deps:
            async with deps.sessions() as session:
                op = await operations.get_operation(session, operation)
            assert deps.actuator is not None
            try:
                row = await deps.actuator.decide(
                    op, uuid.UUID(action_id), approve=approve, actor=_actor()
                )
            except ActionError as exc:
                raise _fail(str(exc)) from exc
            typer.echo(
                f"{row.id}: {row.status}"
                + (f" {json.dumps(row.result)[:400]}" if row.result else "")
            )

    _run(go)


@action_app.command("approve")
def action_approve(operation: OperationOpt, action_id: str, config: ConfigOpt = None) -> None:
    """Approve and execute one pending action."""
    _decide(operation, action_id, True, config)


@action_app.command("reject")
def action_reject(operation: OperationOpt, action_id: str, config: ConfigOpt = None) -> None:
    _decide(operation, action_id, False, config)


@sensor_app.command("set")
def sensor_set(
    operation: OperationOpt,
    name: Annotated[str, typer.Option("--name", help="Sensor name (observer.name)")],
    direction: Annotated[str | None, typer.Option("--direction")] = None,
    tls: Annotated[str | None, typer.Option("--tls", help="metadata|decrypted|none")] = None,
    segment: Annotated[str | None, typer.Option("--segment")] = None,
    tap_mode: Annotated[str | None, typer.Option("--tap-mode")] = None,
    retention_meta_days: Annotated[int | None, typer.Option("--retention-meta-days")] = None,
    retention_pcap_days: Annotated[int | None, typer.Option("--retention-pcap-days")] = None,
    config: ConfigOpt = None,
) -> None:
    """State what a sensor can see. Until someone does, visibility is `unknown`."""
    settings = load_settings(config)

    async def go() -> None:
        async with _db(settings) as sessions, sessions() as session, session.begin():
            op = await operations.get_operation(session, operation)
            nodes = [
                n
                for n in await graph_store.nodes(
                    session, graph=Graph.ENV, scope=str(op.id), kind="sensor"
                )
                if n.props["name"].lower() == name.lower()
            ]
            if not nodes:
                raise _fail(f"no sensor named {name!r}; run discovery first")
            changes = {
                "direction": direction,
                "tls_visibility": tls,
                "segment": segment,
                "tap_mode": tap_mode,
                "retention_meta_days": retention_meta_days,
                "retention_pcap_days": retention_pcap_days,
            }
            for node in nodes:
                props = Sensor.model_validate(
                    node.props | {k: v for k, v in changes.items() if v is not None}
                )
                await graph_store.set_props(session, node, props)
                audit.record(
                    session,
                    actor=_actor(),
                    action="sensor.update",
                    outcome="ok",
                    object_ref=f"sensor:{node.dedup_key}",
                    operation_id=op.id,
                    detail={k: v for k, v in changes.items() if v is not None},
                )
                typer.echo(f"{node.dedup_key}: {json.dumps(props.model_dump())}")

    try:
        _run(go)
    except ValueError as exc:
        raise _fail(f"invalid value: {exc}") from exc


if __name__ == "__main__":
    app()
