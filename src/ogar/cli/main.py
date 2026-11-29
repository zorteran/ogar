"""``ogar`` command line. Thin: parse arguments, call services, print."""

from __future__ import annotations

import asyncio
import fnmatch
import hashlib
import json
import signal
import sys
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any

import typer
from sqlalchemy import select

from ogar.actuator.arkime import PACKET_HUNT, TAG_SESSIONS
from ogar.actuator.service import ActionError
from ogar.agents import mainagent, roles
from ogar.agents.deps import Deps
from ogar.agents.engine import run_mission
from ogar.agents.reporter import build_report
from ogar.attack import stix_loader
from ogar.audit import log as audit
from ogar.backends.base import BackendError, QueryLanguage, SiemBackend
from ogar.backends.registry import create_siem_backend
from ogar.config import Settings, load_settings
from ogar.coverage import engine as coverage
from ogar.cti.extract import extract_report
from ogar.cti.sweep import sweep as ioc_sweep
from ogar.db import migrate
from ogar.db.models import ApiTokenRow, GraphNodeRow, MissionRow, QueryLedgerRow
from ogar.db.session import SessionFactory, make_engine, make_session_factory
from ogar.dco import archive, phases
from ogar.dco import reports as dco_reports
from ogar.dco.asset_profile import (
    ASSET_PROFILER,
    ProfileDiff,
    compare_profiles,
    compute_asset_profile,
    load_profile,
    measure_asset,
)
from ogar.dco.baseline import anomaly_mission_input, compute_baseline
from ogar.dco.baseline import diff as baseline_diff_fn
from ogar.dco.baseline import diff_notes as baseline_diff_notes
from ogar.dco.directory_sync import SyncContext, sync_inventory_from_directory
from ogar.dco.inventory import InventoryError, find_inventory, import_inventory
from ogar.dco.inventory import coverage as inventory_coverage
from ogar.dco.terrain import TerrainError, import_terrain
from ogar.detection import review as detection_review
from ogar.detection.engineer import DetectionError, engineer_detection
from ogar.detection.publish import (
    PublishError,
    export_files,
    find_candidate,
    request_issue,
    request_publication,
)
from ogar.detection.view import candidate_detail
from ogar.discovery.job import discover_operation
from ogar.domain.models import (
    Actor,
    Operation,
    OperationArchivedError,
    QueryContext,
    Scope,
    TimeRange,
)
from ogar.emulation.atomics import load_tests
from ogar.emulation.service import EmulationError, request_emulation, request_scenario
from ogar.emulation.service import verify as verify_emulation
from ogar.evals.golden import (
    aggregate,
    compare,
    load_baseline,
    load_golden,
    make_baseline,
    new_hunts,
    render_aggregate,
    render_comparison,
    render_failures,
    render_spread,
    render_table,
    run_golden,
    save_baseline,
    select_hunts,
    write_results,
)
from ogar.evidence.store import FilesystemEvidenceStore
from ogar.export.docx import markdown_to_docx
from ogar.graphs import store as graph_store
from ogar.graphs.kinds import (
    DISPOSITIONS,
    AssetProfile,
    Baseline,
    Graph,
    HostInventory,
    KeyTerrain,
    Sensor,
    SourceBaseline,
    finding_match_key,
)
from ogar.hunt import alert_queue, alerts, recurring
from ogar.hunt.lease import MissionBusyError
from ogar.hunt.recovery import recover_interrupted
from ogar.hunt.service import HuntError, short
from ogar.hunt.window import resolve_window
from ogar.knowledge.importer import import_facts_csv
from ogar.knowledge.models import AssetKind, FactDraft, Role
from ogar.knowledge.recurrence import propose_recurring
from ogar.knowledge.reviews import (
    VERDICTS,
    ReviewError,
    ReviewService,
    ReviewView,
)
from ogar.knowledge.service import KnowledgeError, KnowledgeService
from ogar.memory import store as memory_store
from ogar.services import accounts, auth, operations
from ogar.services.query import QueryService, SourceError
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
detection_app = typer.Typer(no_args_is_help=True, help="Detection engineering")
cti_app = typer.Typer(no_args_is_help=True, help="CTI: report extraction, IOC sweep")
coverage_app = typer.Typer(no_args_is_help=True, help="ATT&CK coverage")
baseline_app = typer.Typer(no_args_is_help=True, help="Baseline and anomalies")
report_app = typer.Typer(
    no_args_is_help=True, help="Operation reports (SITREP, final, handover, AAR)"
)
terrain_app = typer.Typer(no_args_is_help=True, help="Segments and key terrain")
inventory_app = typer.Typer(no_args_is_help=True, help="Host inventory (endpoint coverage)")
emulation_app = typer.Typer(no_args_is_help=True, help="Adversary emulation (lab allowlist only)")
schedule_app = typer.Typer(no_args_is_help=True, help="Recurring hunts")
alerts_app = typer.Typer(no_args_is_help=True, help="Standing alert-triage queue (read-only)")
memory_app = typer.Typer(no_args_is_help=True, help="Hunt memory")
user_app = typer.Typer(
    no_args_is_help=True,
    help="Local accounts (for signing in to the UI) and API tokens (for scripts)",
)
asset_app = typer.Typer(
    no_args_is_help=True, help="Environment knowledge: assets and analyst facts"
)
fact_app = typer.Typer(no_args_is_help=True, help="Analyst facts about assets (revoke, never edit)")
app.add_typer(db_app, name="db")
app.add_typer(op_app, name="operation")
app.add_typer(attack_app, name="attack")
app.add_typer(ledger_app, name="ledger")
app.add_typer(mission_app, name="mission")
app.add_typer(sensor_app, name="sensor")
app.add_typer(action_app, name="action")
app.add_typer(detection_app, name="detection")
app.add_typer(cti_app, name="cti")
app.add_typer(coverage_app, name="coverage")
app.add_typer(baseline_app, name="baseline")
app.add_typer(report_app, name="report")
app.add_typer(terrain_app, name="terrain")
app.add_typer(inventory_app, name="inventory")
app.add_typer(emulation_app, name="emulation")
app.add_typer(schedule_app, name="schedule")
app.add_typer(alerts_app, name="alerts")
app.add_typer(memory_app, name="memory")
app.add_typer(user_app, name="user")
app.add_typer(asset_app, name="asset")
asset_app.add_typer(fact_app, name="fact")
finding_app = typer.Typer(no_args_is_help=True, help="Analyst review of findings (ADR-016)")
knowledge_app = typer.Typer(no_args_is_help=True, help="Environment knowledge maintenance")
app.add_typer(knowledge_app, name="knowledge")
app.add_typer(finding_app, name="finding")

ConfigOpt = Annotated[Path | None, typer.Option("--config", help="Path to config.yaml")]
OperationOpt = Annotated[str, typer.Option("--operation", "-o", help="Operation name or id")]
#: for commands that work on a mission or need no operation: the same option, optional; when
#: given it is validated (it exists, and the mission belongs to it)
OptionalOperationOpt = Annotated[
    str | None,
    typer.Option("--operation", "-o", help="Operation name or id (checked when given)"),
]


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
    except OperationArchivedError as exc:
        raise _fail(str(exc)) from exc
    except OSError as exc:
        raise _fail(f"connection error: {exc}") from exc


def _fail(message: str) -> typer.Exit:
    typer.secho(message, fg=typer.colors.RED, err=True)
    return typer.Exit(code=1)


async def _check_operation(
    deps: Deps, operation: str | None, mission_id: uuid.UUID | None = None
) -> Operation | None:
    """Validate an optional ``-o/--operation``: it must exist and, when a mission is given,
    own it. Returns the operation (None when none was given)."""
    if operation is None:
        return None
    async with deps.sessions() as session:
        op = await operations.get_operation(session, operation)
    if mission_id is not None:
        try:
            mission = await deps.hunt.get_mission(mission_id)
        except HuntError as exc:
            raise _fail(f"mission not found: {mission_id}") from exc
        if mission.operation_id != op.id:
            raise _fail(f"mission {mission_id} does not belong to operation {op.name!r}")
    return op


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
    source_index: Annotated[
        list[str] | None,
        typer.Option(
            "--source-index",
            help="NAME=PATTERN: index pattern on another source of the environment (repeatable); "
            "-i always means the primary source",
        ),
    ] = None,
    env: Annotated[
        str | None, typer.Option("--env", help="Environment (default: environment from the config)")
    ] = None,
    config: ConfigOpt = None,
) -> None:
    """Create an operation with its scope, bound to one environment."""
    settings = load_settings(config)
    try:
        env_def = settings.environment_def(env)
    except KeyError as exc:
        raise _fail(
            f"{exc.args[0]}; configured: {', '.join(settings.environment_names())}"
        ) from exc
    per_source: dict[str, list[str]] = {}
    for entry in source_index or []:
        src_name, sep, pattern = entry.partition("=")
        src_name = src_name.strip()
        if not sep or not pattern.strip():
            raise _fail(f"--source-index expects NAME=PATTERN, got {entry!r}")
        if src_name == env_def.primary:
            raise _fail(f"{src_name!r} is the primary source of {env_def.name!r}: use -i for it")
        if src_name not in env_def.sources:
            raise _fail(
                f"source {src_name!r} is not in environment {env_def.name!r} "
                f"(members: {', '.join(env_def.sources)})"
            )
        per_source.setdefault(src_name, []).append(pattern.strip())

    async def go() -> None:
        scope = Scope(
            index_patterns=index_pattern,
            sources=per_source,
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
                environment=env_def.name,
            )
        typer.echo(f"operation {op.name} created: {op.id} (environment {env_def.name})")

    try:
        _run(go)
    except ValueError as exc:
        raise _fail(f"invalid operation: {exc}") from exc


@op_app.command("list")
def operation_list(
    archived: Annotated[bool, typer.Option("--archived", help="Only archived operations")] = False,
    all_: Annotated[bool, typer.Option("--all", help="Active and archived operations")] = False,
    config: ConfigOpt = None,
) -> None:
    """Active operations (``--archived``: only the archived ones, ``--all``: both)."""
    settings = load_settings(config)
    which: operations.ArchiveFilter = "all" if all_ else "archived" if archived else "active"

    async def go() -> None:
        async with _db(settings) as sessions, sessions() as session:
            for op in await operations.list_operations(session, which):
                mark = "  ARCHIVED" if op.archived else ""
                typer.echo(
                    f"{op.id}  {op.name}  [{op.classification}]  phase={op.phase.value}  "
                    f"env={op.environment}  {_scope_sources(settings, op)}  "
                    f"window={op.scope.time_from.isoformat()}..{op.scope.time_to.isoformat()}{mark}"
                )

    _run(go)


@op_app.command("archive")
def operation_archive(
    name: Annotated[str, typer.Argument(help="Operation name or id")],
    reason: Annotated[str, typer.Option("--reason", help="Why (3-500 characters)")],
    config: ConfigOpt = None,
) -> None:
    """Put an operation away: read-only, reversible, nothing is deleted."""
    settings = load_settings(config)

    async def go() -> None:
        async with _db(settings) as sessions, sessions() as session, session.begin():
            try:
                op = await operations.archive_operation(
                    session, name, reason=reason, actor=_actor()
                )
            except (
                operations.OperationBusyError,
                operations.OperationStateError,
                ValueError,
            ) as exc:
                raise _fail(str(exc)) from exc
        typer.echo(
            f"{op.name}: archived (read-only); undo with: ogar operation unarchive {op.name}"
        )

    _run(go)


@op_app.command("unarchive")
def operation_unarchive(
    name: Annotated[str, typer.Argument(help="Operation name or id")], config: ConfigOpt = None
) -> None:
    """Make an archived operation active again."""
    settings = load_settings(config)

    async def go() -> None:
        async with _db(settings) as sessions, sessions() as session, session.begin():
            try:
                op = await operations.unarchive_operation(session, name, actor=_actor())
            except operations.OperationStateError as exc:
                raise _fail(str(exc)) from exc
        typer.echo(f"{op.name}: active again")

    _run(go)


@op_app.command("delete")
def operation_delete(
    name: Annotated[str, typer.Argument(help="Operation name or id")],
    confirm: Annotated[str, typer.Option("--confirm", help="The operation's name, again")],
    config: ConfigOpt = None,
) -> None:
    """Delete an EMPTY operation (no missions, ledger, actions, candidates, verdicts).
    Anything else: archive it instead."""
    settings = load_settings(config)

    async def go() -> None:
        async with _db(settings) as sessions, sessions() as session, session.begin():
            try:
                result = await operations.delete_operation(
                    session, name, confirm=confirm, actor=_actor()
                )
            except (operations.OperationNotEmptyError, operations.ConfirmationError) as exc:
                raise _fail(str(exc)) from exc
        typer.echo(f"{result['name']}: deleted (audit rows kept)")

    _run(go)


def _scope_sources(settings: Settings, op: Operation) -> str:
    """``central[primary]=a,b sonda=c`` - the scope's index patterns per source."""
    try:
        primary = settings.primary_source(op.environment)
    except KeyError:
        primary = None  # environment not configured on this instance
    parts = [
        f"{primary or '(primary)'}{'[primary]' if primary else ''}={','.join(op.scope.index_patterns)}"
    ]
    parts += [f"{name}={','.join(p)}" for name, p in op.scope.sources.items() if name != primary]
    return "sources: " + " ".join(parts)


@op_app.command("show")
def operation_show(operation: OperationOpt, config: ConfigOpt = None) -> None:
    """Environment, sources and scope of one operation."""
    settings = load_settings(config)

    async def go() -> None:
        async with _db(settings) as sessions, sessions() as session:
            op = await operations.get_operation(session, operation)
        typer.echo(f"{op.id}  {op.name}  [{op.classification}]  phase={op.phase.value}")
        try:
            env = settings.environment_def(op.environment)
            members = ", ".join(
                f"{s}{' (primary)' if s == env.primary else ''}" for s in env.sources
            )
            typer.echo(f"environment: {op.environment}  sources: {members}")
        except KeyError:
            typer.echo(f"environment: {op.environment}  (not configured on this instance)")
        typer.echo(_scope_sources(settings, op))
        typer.echo(f"window: {op.scope.time_from.isoformat()} .. {op.scope.time_to.isoformat()}")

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
    settings: Settings, fn: Callable[[SessionFactory, dict[str, SiemBackend]], Awaitable[T]]
) -> T:
    """Run ``fn`` with one SIEM backend per configured source (all closed afterwards)."""
    names = list(
        dict.fromkeys(
            src
            for env in settings.environment_names()
            for src in settings.environment_def(env).sources
        )
    )
    backends = {name: create_siem_backend(settings.source(name)) for name in names}
    try:
        async with _db(settings) as sessions:
            return await fn(sessions, backends)
    finally:
        for backend in backends.values():
            await backend.aclose()


@app.command()
def discover(operation: OperationOpt, config: ConfigOpt = None) -> None:
    """Discover data sources, fields, sensors and rules inside the operation scope."""
    settings = load_settings(config)

    async def go(sessions: SessionFactory, backends: dict[str, SiemBackend]) -> None:
        async with sessions() as session:
            op = await operations.get_operation(session, operation)
        try:
            env = settings.environment_def(op.environment)
        except KeyError as exc:
            raise _fail(f"operation {op.name}: {exc.args[0]}") from exc
        run = await discover_operation(sessions, backends, op, actor=_actor(), primary=env.primary)
        summaries = run.summaries
        _echo_json(
            next(iter(summaries.values())).model_dump()
            if len(summaries) == 1
            else {name: summary.model_dump() for name, summary in summaries.items()}
        )
        for name, summary in summaries.items():
            for alias in summary.esql_blocked_clusters:
                typer.echo(
                    f"WARNING: remote cluster {alias} (source {name}): ES|QL cross-cluster search "
                    "is BLOCKED (needs an Enterprise-level licence on the querying cluster); "
                    "structured tools use plain search there where it works - see `warnings`",
                    err=True,
                )
        typer.echo(
            f"assets of environment {op.environment!r}: "
            f"{run.assets_created} new, {run.assets_updated} updated"
        )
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
    source: Annotated[
        str | None, typer.Option("--source", help="Source to query (default: primary)")
    ] = None,
    config: ConfigOpt = None,
) -> None:
    """Run one query through the guard. Prints a summary, never the raw result."""
    if (esql is None) == (eql is None):
        raise _fail("give exactly one of --esql / --eql")
    settings = load_settings(config)
    language = QueryLanguage.ESQL if esql is not None else QueryLanguage.EQL
    text = esql if esql is not None else eql
    assert text is not None

    async def go(sessions: SessionFactory, backends: dict[str, SiemBackend]) -> int:
        async with sessions() as session:
            op = await operations.get_operation(session, operation)
        window = None
        if time_from or time_to:
            window = TimeRange(
                start=_parse_ts(time_from) if time_from else op.scope.time_from,
                end=_parse_ts(time_to) if time_to else op.scope.time_to,
            )
        service = QueryService(
            sessions,
            backends,
            FilesystemEvidenceStore(settings.evidence.root),
            settings.environment,
            environments={n: settings.environment_def(n) for n in settings.environment_names()},
        )
        outcome = await service.run(
            QueryContext(operation=op, actor=_actor()),
            language=language,
            text=text,
            time_range=window,
            target=target,
            max_rows=max_rows,
            source=source,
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
                    f"source={(row.source or '-'):10} hits={row.hit_count!s:6} evidence={(row.evidence_ref or '-')[:12]}  "
                    f"{' '.join(row.query_text.split())[:80]}"
                    + (f"\n    reason: {row.reject_reason}" if row.reject_reason else "")
                )

    _run(go)


async def _run_mission(
    deps: Deps,
    op: Operation,
    title: str,
    input_text: str,
    input_kind: str,
    out: Path | None,
    window: TimeRange | None = None,
) -> None:
    try:
        mission = await deps.hunt.create_mission(
            op,
            title=title,
            input_text=input_text,
            input_kind=input_kind,
            actor=_actor(),
            window=window,
        )
    except HuntError as exc:
        raise _fail(str(exc)) from exc
    typer.echo(f"mission {mission.id}")
    if window is not None:
        typer.echo(f"  window: {window.start.isoformat()} .. {window.end.isoformat()}")
    await roles.run_intake(deps, op, mission.id)
    for hyp in (await deps.hunt.snapshot(mission.id)).of("hypothesis"):
        typer.echo(f"  hypothesis [{hyp.props['status']}] {hyp.props['statement']}")
    run = await run_mission(deps, op, mission.id)
    report = await build_report(deps, op, mission.id)
    await memory_store.remember_mission(deps, mission.id)
    target = out or Path("var/reports") / f"{mission.id}.md"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(report, encoding="utf-8")
    typer.echo(
        f"closed: wakes={run.planner_wakes} intents={run.intents_run} "
        f"tokens={run.prompt_tokens}+{run.completion_tokens} (cached {run.cached_tokens}) "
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
    last_hours: Annotated[
        int | None,
        typer.Option("--last-hours", min=1, help="Only the last N hours (inside the operation)"),
    ] = None,
    time_from: Annotated[str | None, typer.Option("--from", help="Window start, ISO 8601")] = None,
    time_to: Annotated[str | None, typer.Option("--to", help="Window end, ISO 8601")] = None,
    config: ConfigOpt = None,
) -> None:
    """Create a mission and run it to a report: intake -> planner/workers -> PEAK report.

    The window options narrow the operation's time window for this mission; a window outside
    the operation's is refused, never clamped."""
    settings = load_settings(config)

    async def go() -> None:
        async with runtime(settings) as deps:
            async with deps.sessions() as session:
                op = await operations.get_operation(session, operation)
            try:
                window = resolve_window(
                    op.scope,
                    last_hours=last_hours,
                    window_from=_parse_ts(time_from) if time_from else None,
                    window_to=_parse_ts(time_to) if time_to else None,
                )
            except (HuntError, ValueError) as exc:
                raise _fail(str(exc)) from exc
            await _run_mission(deps, op, title or input_text[:80], input_text, "text", out, window)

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
    tag: Annotated[
        list[str] | None, typer.Option("--tag", help="Run only hunts with this tag (repeatable)")
    ] = None,
    repeat: Annotated[int, typer.Option("--repeat", min=1, help="Runs per hunt")] = 1,
    baseline: Annotated[Path, typer.Option("--baseline", help="Baseline JSON")] = Path(
        "evals/baseline.json"
    ),
    save_baseline_flag: Annotated[
        bool,
        typer.Option("--save-baseline", help="Write this run's aggregate to the baseline path"),
    ] = False,
    no_compare: Annotated[
        bool, typer.Option("--no-compare", help="Do not compare with the baseline")
    ] = False,
    config: ConfigOpt = None,
) -> None:
    """Run golden hunts end to end and print the metrics.

    ``--repeat N`` runs every selected hunt N times. After the per-run table the command prints
    the spread of verdict signatures, finding techniques, finding counts and tokens. The spread
    is a report: it does not change the exit code.

    Exit code 1 if any run failed OR the aggregate regressed against the baseline (lower pass
    rate, a baseline hunt missing from an unfiltered run, or mean tokens up more than 25% -
    the token case is printed as a warning but still fails the command). With --save-baseline
    the comparison is skipped and the baseline is overwritten.
    """
    settings = load_settings(config)
    hunts = select_hunts(load_golden(golden), only, tag)
    unfiltered = not only and not tag

    async def go() -> bool:
        scores = []
        async with runtime(settings) as deps:
            async with deps.sessions() as session:
                op = await operations.get_operation(session, operation)
            for hunt in hunts:
                for i in range(repeat):
                    typer.echo(f"running {hunt.id} [{i + 1}/{repeat}] ...")
                    scores.append(await run_golden(deps, op, hunt))
                    typer.echo(
                        f"  -> {'PASS' if scores[-1].passed else 'FAIL'} {scores[-1].verdicts}"
                    )
        aggregates = aggregate(scores)
        model = settings.llm.model_for("worker")
        typer.echo(render_table(scores))
        failures = render_failures(scores)
        if failures:
            typer.echo("\n" + failures)
        typer.echo("\n" + render_aggregate(aggregates))
        typer.echo("\n" + render_spread(aggregates))
        typer.echo(f"results: {write_results(scores, Path('var/evals'), model, aggregates)}")
        regressed = False
        if save_baseline_flag:
            save_baseline(make_baseline(aggregates, model, repeat), baseline)
            typer.echo(f"baseline saved: {baseline}")
        elif not no_compare and baseline.exists():
            base = load_baseline(baseline)
            regressions = compare(aggregates, base, check_missing=unfiltered)
            typer.echo("\n" + render_comparison(aggregates, base, regressions))
            for hunt_id in new_hunts(aggregates, base):
                typer.echo(f"new hunt (not in baseline): {hunt_id}")
            regressed = bool(regressions)
        return all(s.passed for s in scores) and not regressed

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
            # sessions live in the Arkime of one cluster: one action per instance
            by_cluster: dict[str | None, set[str]] = {}
            for obs in snapshot.of("observation"):
                for ref in obs.props.get("net_session_refs", []):
                    if ref.get("arkime_id"):
                        by_cluster.setdefault(ref.get("cluster"), set()).add(ref["arkime_id"])
            if not by_cluster:
                raise _fail("this mission references no Arkime sessions")
            assert deps.actuator is not None
            tag = f"ogar-mission-{mission_id.hex[:8]}"
            for cluster, found in sorted(by_cluster.items(), key=lambda kv: kv[0] or ""):
                ids = sorted(found)
                where = f" on {cluster}" if cluster else ""
                try:
                    row = await deps.actuator.request(
                        op,
                        kind=TAG_SESSIONS,
                        summary=f"Tag {len(ids)} Arkime session(s){where} with {tag}",
                        params={
                            "session_ids": ids,
                            "tags": [tag],
                            **({"cluster": cluster} if cluster else {}),
                        },
                        actor=_actor(),
                        mission_id=mission_id,
                    )
                except ActionError as exc:
                    raise _fail(str(exc)) from exc
                typer.echo(f"requested {row.id} (pending approval): {row.summary}")

    _run(go)


@action_app.command("packet-hunt")
def action_packet_hunt(
    operation: OperationOpt,
    search: Annotated[str, typer.Option("--search", help="ASCII string to find in the packets")],
    expression: Annotated[str, typer.Option("--expression", "-e", help="Arkime session query")],
    time_from: Annotated[str | None, typer.Option("--from")] = None,
    time_to: Annotated[str | None, typer.Option("--to")] = None,
    mission: Annotated[str | None, typer.Option("--mission", help="Mission id")] = None,
    name: Annotated[str | None, typer.Option("--name")] = None,
    cluster: Annotated[
        str | None, typer.Option("--cluster", help="Remote cluster (sensor) whose Arkime to use")
    ] = None,
    config: ConfigOpt = None,
) -> None:
    """Request an Arkime packet search (Hunt) over the sessions a query selects.

    The query first runs through the network guard (scope, fields, ledger); the job itself is
    created in Arkime only after a human approves the action.
    """
    settings = load_settings(config)

    async def go() -> None:
        async with runtime(settings) as deps:
            async with deps.sessions() as session:
                op = await operations.get_operation(session, operation)
            if deps.net is None or deps.actuator is None:
                raise _fail("no network backend configured")
            window = TimeRange(
                start=_parse_ts(time_from) if time_from else op.scope.time_from,
                end=_parse_ts(time_to) if time_to else op.scope.time_to,
            )
            mission_id = uuid.UUID(mission) if mission else None
            ctx = QueryContext(operation=op, actor=_actor(), mission_id=mission_id)
            found = await deps.net.sessions(
                ctx, expression, time_range=window, limit=200, cluster=cluster
            )
            if not found.ok:
                raise _fail(f"{found.status.value}: {found.reason}")
            if not found.sessions:
                raise _fail("the query matches no sessions; nothing to hunt in")
            try:
                row = await deps.actuator.request(
                    op,
                    kind=PACKET_HUNT,
                    summary=f"Packet search {search!r} in {len(found.sessions)} session(s)",
                    params={
                        "name": name or f"ogar {datetime.now(UTC):%Y%m%d-%H%M%S}",
                        "expression": deps.net.scoped(ctx, expression),
                        "search": search,
                        "time_from": window.start.isoformat(),
                        "time_to": window.end.isoformat(),
                        "total": len(found.sessions),
                        **({"cluster": cluster} if cluster else {}),
                    },
                    actor=_actor(),
                    mission_id=mission_id,
                )
            except ActionError as exc:
                raise _fail(str(exc)) from exc
            typer.echo(f"requested {row.id} (pending approval): {row.summary}")

    _run(go)


@action_app.command("hunt-status")
def action_hunt_status(
    operation: OperationOpt,
    hunt_id: Annotated[str | None, typer.Option("--id", help="Arkime hunt id")] = None,
    cluster: Annotated[
        str | None, typer.Option("--cluster", help="Remote cluster (sensor) whose Arkime to ask")
    ] = None,
    config: ConfigOpt = None,
) -> None:
    """Status and match counts of Arkime packet-search jobs (read only, ledgered)."""
    settings = load_settings(config)

    async def go() -> None:
        async with runtime(settings) as deps:
            async with deps.sessions() as session:
                op = await operations.get_operation(session, operation)
            if deps.net is None:
                raise _fail("no network backend configured")
            outcome = await deps.net.hunt_status(
                QueryContext(operation=op, actor=_actor()), hunt_id, cluster=cluster
            )
            if not outcome.ok:
                raise _fail(f"{outcome.status.value}: {outcome.reason}")
            _echo_json(outcome.hunts)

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


MissionOpt = Annotated[str, typer.Option("--mission", help="Mission id")]
SourceOpt = Annotated[
    str | None,
    typer.Option(
        "--source",
        help="Source (connection) to use; must be in the operation scope. Default: the primary "
        "source of the operation's environment.",
    ),
]
SourcesOpt = Annotated[
    list[str] | None,
    typer.Option(
        "--source",
        help="Only this source (repeatable; must be in the operation scope). Default: every "
        "source in scope, each asked on its own.",
    ),
]


@detection_app.command("create")
def detection_create(
    operation: OperationOpt,
    mission: MissionOpt,
    finding: Annotated[str, typer.Option("--finding", help="Finding id (8 hex)")],
    kind: Annotated[str, typer.Option("--kind", help="auto | elastic | suricata")] = "auto",
    hint: Annotated[
        str | None, typer.Option("--hint", help="Analyst guidance for the rule")
    ] = None,
    source: SourceOpt = None,
    config: ConfigOpt = None,
) -> None:
    """Run the detection engineer on one finding: rule + validation + backtest + triage guide.

    The rule belongs to one source (--source): probe, backtest and index patterns use it."""
    settings = load_settings(config)

    async def go() -> None:
        async with runtime(settings) as deps:
            async with deps.sessions() as session:
                op = await operations.get_operation(session, operation)
            try:
                node_id, built = await engineer_detection(
                    deps, op, uuid.UUID(mission), finding, kind=kind, hint=hint, source=source
                )
            except DetectionError as exc:
                raise _fail(str(exc)) from exc
            shown = source if source and source != deps.query.primary_of(op) else None
            typer.echo(
                f"detection candidate {node_id.hex[:8]} ({built.kind}): {built.slug}"
                + (f" [source: {shown}]" if shown else "")
            )
            for check in built.validation.checks:
                typer.echo(f"  ok      {check}")
            for skipped in built.validation.skipped:
                typer.echo(f"  skipped {skipped}")
            b = built.backtest
            typer.echo(
                f"  backtest: {b.total_hits} hits, {b.hits_on_finding_entities} on the finding, "
                f"{b.other_hits} unrelated; fires_on_attack={b.fires_on_attack} "
                f"quiet_on_baseline={b.quiet_on_baseline}"
            )
            for path in built.files:
                typer.echo(f"  file    {path}")

    _run(go)


@detection_app.command("list")
def detection_list(
    mission: MissionOpt, operation: OptionalOperationOpt = None, config: ConfigOpt = None
) -> None:
    """List a mission's detection candidates (the source is shown when it is not the primary)."""
    settings = load_settings(config)

    async def go() -> None:
        async with runtime(settings) as deps:
            await _check_operation(deps, operation, uuid.UUID(mission))
            snapshot = await deps.hunt.snapshot(uuid.UUID(mission))
            async with deps.sessions() as session:
                op = await operations.get_operation(session, str(snapshot.mission.operation_id))
            primary = deps.query.primary_of(op)
            for cand in snapshot.of("detection_candidate"):
                p = cand.props
                src = p.get("source")
                where = f"  [source: {src}]" if src and src != primary else ""
                typer.echo(f"{cand.id.hex[:8]}  {p['kind']:8} {p['status']:10} {p['title']}{where}")

    _run(go)


@detection_app.command("export")
def detection_export(
    mission: MissionOpt,
    candidate: str,
    operation: OptionalOperationOpt = None,
    directory: Annotated[Path, typer.Option("--dir")] = Path("var/detections-export"),
    config: ConfigOpt = None,
) -> None:
    """Write a candidate's files to a directory (read-only use of the evidence store)."""
    settings = load_settings(config)

    async def go() -> None:
        async with runtime(settings) as deps:
            await _check_operation(deps, operation, uuid.UUID(mission))
            try:
                node = await find_candidate(deps, uuid.UUID(mission), candidate)
            except PublishError as exc:
                raise _fail(str(exc)) from exc
            for path, data in export_files(deps, node).items():
                target = directory / path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
                typer.echo(str(target))

    _run(go)


@detection_app.command("show")
def detection_show(
    candidate: str,
    mission: MissionOpt,
    operation: OptionalOperationOpt = None,
    as_json: Annotated[bool, typer.Option("--json")] = False,
    config: ConfigOpt = None,
) -> None:
    """Print one candidate: rule, Kibana rule, backtest, validation and triage guide (the same
    content as `GET /api/operations/{id}/detections/{candidate}`)."""
    settings = load_settings(config)

    async def go() -> None:
        async with runtime(settings) as deps:
            await _check_operation(deps, operation, uuid.UUID(mission))
            try:
                node = await find_candidate(deps, uuid.UUID(mission), candidate)
            except PublishError as exc:
                raise _fail(str(exc)) from exc
            detail = candidate_detail(deps, node)
        if as_json:
            _echo_json(detail)
            return
        typer.echo(f"{detail['ref']}  {detail['kind']}  stage {detail['stage']}  {detail['title']}")
        typer.echo(
            f"status {detail['status']}; ATT&CK {', '.join(detail['technique_ids']) or 'n/a'}"
            + (f"; source {detail['source']}" if detail["source"] else "")
        )
        v = detail["validation"]
        typer.echo("\n== validation")
        for check in v.get("checks", []):
            typer.echo(f"  ok      {check}")
        for error in v.get("errors", []):
            typer.echo(f"  ERROR   {error}")
        for skipped in v.get("skipped", []):
            typer.echo(f"  skipped {skipped}")
        for note in v.get("notes", []):
            typer.echo(f"  note    {note}")
        typer.echo("\n== backtest")
        for key, value in detail["backtest"].items():
            typer.echo(f"  {key}: {value}")
        typer.echo(f"\n== rule ({detail['rule_path'] or 'none'})")
        typer.echo(detail["rule_text"] or "(no rule file)")
        if detail["kibana_rule"] is not None:
            typer.echo("\n== Kibana rule (created disabled)")
            _echo_json(detail["kibana_rule"])
        typer.echo("\n== triage guide")
        typer.echo(detail["triage_guide"] or "(none)")

    _run(go)


@detection_app.command("issue")
def detection_issue(
    operation: OperationOpt,
    mission: MissionOpt,
    candidate: str,
    stage: Annotated[str, typer.Option("--stage", help="Lifecycle stage label.")] = "tuning",
    note: Annotated[str, typer.Option("--note")] = "",
    config: ConfigOpt = None,
) -> None:
    """Request a GitLab issue for lifecycle work on a candidate (after `ogar action approve`)."""
    settings = load_settings(config)

    async def go() -> None:
        async with runtime(settings) as deps:
            async with deps.sessions() as session:
                op = await operations.get_operation(session, operation)
            try:
                row = await request_issue(
                    deps, op, uuid.UUID(mission), candidate, actor=_actor(), stage=stage, note=note
                )
            except (PublishError, ActionError) as exc:
                raise _fail(str(exc)) from exc
            typer.echo(f"requested {row.id} [{row.kind}] pending approval: {row.summary}")

    _run(go)


@detection_app.command("publish")
def detection_publish(
    operation: OperationOpt,
    mission: MissionOpt,
    candidate: str,
    kibana_space: Annotated[str | None, typer.Option("--kibana-space")] = None,
    config: ConfigOpt = None,
) -> None:
    """Request a merge request (or local branch) and optionally a disabled Kibana rule.

    Nothing is written until `ogar action approve`."""
    settings = load_settings(config)

    async def go() -> None:
        async with runtime(settings) as deps:
            async with deps.sessions() as session:
                op = await operations.get_operation(session, operation)
            try:
                rows = await request_publication(
                    deps,
                    op,
                    uuid.UUID(mission),
                    candidate,
                    actor=_actor(),
                    kibana_space=kibana_space,
                )
            except (PublishError, ActionError) as exc:
                raise _fail(str(exc)) from exc
            for row in rows:
                typer.echo(f"requested {row.id} [{row.kind}] pending approval: {row.summary}")

    _run(go)


@cti_app.command("extract")
def cti_extract(
    report: Path,
    operation: Annotated[
        str | None,
        typer.Option("--operation", "-o", help="Add the report to this operation's focus"),
    ] = None,
    no_llm: Annotated[bool, typer.Option("--no-llm", help="Only deterministic extraction")] = False,
    config: ConfigOpt = None,
) -> None:
    """CTI report (PDF/HTML/text/STIX/MISP) -> techniques, actors, IOCs in the threat graph."""
    settings = load_settings(config)

    async def go() -> None:
        async with runtime(settings) as deps:
            op = None
            if operation:
                async with deps.sessions() as session:
                    op = await operations.get_operation(session, operation)
            result = await extract_report(
                deps, report, operation=op, actor=_actor(), use_llm=not no_llm
            )
            typer.echo(f"report {result.report_sha256[:16]}  {result.title}")
            typer.echo(f"techniques ({len(result.techniques)}):")
            for tid, why in sorted(result.techniques.items()):
                typer.echo(f"  {tid:10} {why[:110]}")
            typer.echo(f"actors: {', '.join(result.actors) or '-'}")
            typer.echo(f"iocs: {len(result.iocs)}")
            for ioc in result.iocs[:15]:
                typer.echo(f"  {ioc.ioc_type:7} {ioc.value}")
            for item in result.rejected:
                typer.secho(f"  rejected: {item}", fg=typer.colors.YELLOW)

    _run(go)


@cti_app.command("focus")
def cti_focus(
    operation: OperationOpt,
    actor_id: Annotated[
        list[str] | None, typer.Option("--actor", help="ATT&CK group id, e.g. G0016")
    ] = None,
    technique: Annotated[list[str] | None, typer.Option("--technique")] = None,
    config: ConfigOpt = None,
) -> None:
    """Say which actors and techniques matter to the protected organisation."""
    settings = load_settings(config)

    async def go() -> None:
        async with _db(settings) as sessions, sessions() as session, session.begin():
            op = await operations.get_operation(session, operation)
            op.require_writable()
            focus = await coverage.get_focus(session, op.id)
            for tid in technique or []:
                status = await stix_loader.validate_technique_id(session, tid)
                if status is not stix_loader.TechniqueStatus.VALID:
                    raise _fail(f"{tid}: {status.value}")
            for aid in actor_id or []:
                if (
                    await graph_store.find_node(
                        session,
                        graph=Graph.THREAT,
                        scope="global",
                        kind="actor",
                        dedup_key=aid.upper(),
                    )
                    is None
                ):
                    raise _fail(f"{aid}: unknown actor id")
            focus.actor_ids = sorted(set(focus.actor_ids) | {a.upper() for a in actor_id or []})
            focus.technique_ids = sorted(
                set(focus.technique_ids) | {t.upper() for t in technique or []}
            )
            await graph_store.upsert_node(
                session, graph=Graph.ENV, scope=str(op.id), kind="threat_focus", props=focus,
                classification=op.classification, actor=_actor(),
            )  # fmt: skip
            _echo_json(focus.model_dump())

    _run(go)


@cti_app.command("sweep")
def cti_sweep(operation: OperationOpt, source: SourcesOpt = None, config: ConfigOpt = None) -> None:
    """Deterministic IOC sweep over the SIEM and Arkime (no LLM), per source and per Arkime."""
    settings = load_settings(config)

    async def go() -> None:
        async with runtime(settings) as deps:
            async with deps.sessions() as session:
                op = await operations.get_operation(session, operation)
            try:
                result = await ioc_sweep(deps, op, sources=source)
            except SourceError as exc:
                raise _fail(str(exc)) from exc
            typer.echo(
                f"swept {result.swept} active indicators in {result.queries} queries "
                f"({result.skipped_inactive} inactive skipped)"
            )
            for s in result.sightings:
                typer.echo(
                    f"  HIT {s.ioc_type:7} {s.value:40} x{s.count:<6} {s.where} ledger={s.ledger_id}"
                )
            for note in result.notes:
                typer.echo(f"  note: {note}")
            if result.mission_id:
                typer.echo(f"leads recorded in mission {result.mission_id}")

    _run(go)


@coverage_app.command("show")
def coverage_show(
    operation: OperationOpt,
    all_techniques: Annotated[
        bool, typer.Option("--all", help="Not only techniques in focus")
    ] = False,
    out: Annotated[
        Path | None, typer.Option("--out", help="Directory for Navigator layers + matrix")
    ] = None,
    config: ConfigOpt = None,
) -> None:
    """Coverage matrix: technique x telemetry x rule x hunt, plus ATT&CK Navigator layers."""
    settings = load_settings(config)

    async def go() -> None:
        async with _db(settings) as sessions, sessions() as session:
            op = await operations.get_operation(session, operation)
            rows = await coverage.compute(
                session,
                op,
                reviews=ReviewService(
                    sessions, KnowledgeService(sessions, settings.classification.default)
                ),
            )
        shown = rows if all_techniques else [r for r in rows if r.in_focus]
        typer.echo(f"{'technique':11} {'prio':>5} {'host':5} {'net':5} {'rule':4} {'hunt':13} gaps")
        for r in shown[:60]:
            host = "yes" if r.host.available else ("NO" if r.host.required else "-")
            net = "yes" if r.network.available else ("NO" if r.network.required else "-")
            typer.echo(
                f"{r.technique_id:11} {r.priority:>5} {host:5} {net:5} "
                f"{len(r.rules) + len(r.detection_candidates):<4} {r.result:13} {'; '.join(r.gaps)[:90]}"
            )
        typer.echo(f"{len(shown)} technique(s) shown of {len(rows)}")
        if out is not None:
            out.mkdir(parents=True, exist_ok=True)
            for name, layer in coverage.navigator_layers(rows, op.name).items():
                (out / f"navigator_{name}.json").write_text(
                    json.dumps(layer, indent=2), encoding="utf-8"
                )
            (out / "coverage_matrix.json").write_text(
                json.dumps([r.model_dump() for r in shown], indent=2), encoding="utf-8"
            )
            typer.echo(f"written: {out}/navigator_*.json, coverage_matrix.json")

    _run(go)


@coverage_app.command("missions")
def coverage_missions(
    operation: OperationOpt,
    create: Annotated[int, typer.Option("--create", help="Create the top N as open missions")] = 0,
    config: ConfigOpt = None,
) -> None:
    """Missions proposed from coverage gaps, by priority."""
    settings = load_settings(config)

    async def go() -> None:
        async with runtime(settings) as deps:
            async with deps.sessions() as session:
                op = await operations.get_operation(session, operation)
                rows = await coverage.compute(session, op, reviews=deps.reviews)
            proposals = coverage.propose_missions(rows)
            for i, m in enumerate(proposals, 1):
                typer.echo(f"{i:>2}. [{m.priority:>5}] {m.title}\n      {m.rationale}")
            for m in proposals[:create]:
                mission = await deps.hunt.create_mission(
                    op,
                    title=m.title,
                    input_text=m.input_text,
                    input_kind="coverage_gap",
                    actor=_actor(),
                )
                typer.echo(f"created mission {mission.id}: {m.title}")

    _run(go)


@op_app.command("status")
def operation_status(operation: OperationOpt, config: ConfigOpt = None) -> None:
    """Phase and checklist of the operation."""
    settings = load_settings(config)

    async def go() -> None:
        async with _db(settings) as sessions, sessions() as session:
            op = await operations.get_operation(session, operation)
            items = await phases.checklist(session, op)
        for phase in phases.ORDER:
            marker = ">>" if phase == op.phase else "  "
            typer.echo(f"{marker} {phases.TITLES[phase]}")
            for item in (i for i in items if i.phase == phase):
                typer.echo(f"     [{'x' if item.done else ' '}] {item.text}  ({item.detail})")

    _run(go)


@op_app.command("advance")
def operation_advance(
    operation: OperationOpt,
    force: Annotated[
        bool, typer.Option("--force", help="Advance with open items (audited)")
    ] = False,
    config: ConfigOpt = None,
) -> None:
    """Move the operation to its next phase."""
    settings = load_settings(config)

    async def go() -> None:
        async with _db(settings) as sessions, sessions() as session, session.begin():
            op = await operations.get_operation(session, operation)
            try:
                new_phase = await phases.advance(session, op, actor=_actor(), force=force)
            except phases.PhaseError as exc:
                raise _fail(str(exc)) from exc
            typer.echo(f"{op.name}: {phases.TITLES[op.phase]} -> {phases.TITLES[new_phase]}")

    _run(go)


@op_app.command("export")
def operation_export(
    operation: OperationOpt, out: Annotated[Path, typer.Option("--out")], config: ConfigOpt = None
) -> None:
    """Write the whole operation (graphs, ledger, evidence, reports) to a portable archive."""
    settings = load_settings(config)

    async def go() -> None:
        async with runtime(settings) as deps:
            async with deps.sessions() as session:
                op = await operations.get_operation(session, operation)
            data = await archive.export_operation(
                deps.sessions, deps.query.store, op.id, actor=_actor()
            )
            out.write_bytes(data)
            fingerprint = await archive.digest(deps.sessions, op.id)
            typer.echo(f"{out}: {len(data)} bytes")
            typer.echo(
                "digest "
                + hashlib.sha256(json.dumps(fingerprint, sort_keys=True).encode()).hexdigest()
            )

    _run(go)


@op_app.command("import")
def operation_import(archive_path: Path, config: ConfigOpt = None) -> None:
    """Merge an operation archive into this instance (idempotent, checksums verified first)."""
    settings = load_settings(config)

    async def go() -> None:
        async with runtime(settings) as deps:
            try:
                manifest, _, _ = archive.read_archive(archive_path.read_bytes())
                inserted = await archive.import_operation(
                    deps.sessions, deps.query.store, archive_path.read_bytes(), actor=_actor()
                )
            except archive.ArchiveError as exc:
                raise _fail(str(exc)) from exc
            typer.echo(f"operation {manifest['operation_name']} ({manifest['operation_id']})")
            for name, count in inserted.items():
                typer.echo(f"  {name:16} +{count} (archive has {manifest['tables'][name]['rows']})")
            fingerprint = await archive.digest(deps.sessions, uuid.UUID(manifest["operation_id"]))
            typer.echo(
                "digest "
                + hashlib.sha256(json.dumps(fingerprint, sort_keys=True).encode()).hexdigest()
            )

    _run(go)


@terrain_app.command("import")
def terrain_import(operation: OperationOpt, csv_path: Path, config: ConfigOpt = None) -> None:
    """Import segments and key terrain from CSV (type,name,cidrs,hosts,ips,segment,criticality,owner,note)."""
    settings = load_settings(config)

    async def go() -> None:
        async with _db(settings) as sessions, sessions() as session, session.begin():
            op = await operations.get_operation(session, operation)
            try:
                segments, terrain = await import_terrain(session, op, csv_path, actor=_actor())
            except TerrainError as exc:
                raise _fail(str(exc)) from exc
            typer.echo(f"imported {segments} segment(s), {terrain} key terrain object(s)")

    _run(go)


@inventory_app.command("import")
def inventory_import(operation: OperationOpt, path: Path, config: ConfigOpt = None) -> None:
    """Import the host inventory (txt: one host per line; CSV: `host` or `name` column)."""
    settings = load_settings(config)

    async def go() -> None:
        async with _db(settings) as sessions, sessions() as session, session.begin():
            op = await operations.get_operation(session, operation)
            try:
                count = await import_inventory(session, op, path, actor=_actor())
            except (InventoryError, OSError) as exc:
                raise _fail(str(exc)) from exc
            typer.echo(f"imported {count} host(s)")

    _run(go)


@inventory_app.command("sync")
def inventory_sync(
    operation: OperationOpt,
    directory: Annotated[
        list[str] | None,
        typer.Option("--directory", help="Only this configured directory (repeatable)"),
    ] = None,
    config: ConfigOpt = None,
) -> None:
    """Host inventory from Active Directory / LDAP computer objects (read-only)."""
    settings = load_settings(config)

    async def go() -> None:
        async with _db(settings) as sessions:
            async with sessions() as session:
                op = await operations.get_operation(session, operation)
            knowledge = KnowledgeService(sessions, settings.classification.default)
            ctx = SyncContext(settings=settings, sessions=sessions, knowledge=knowledge)
            try:
                res = await sync_inventory_from_directory(ctx, op, _actor(), directory or None)
            except InventoryError as exc:
                raise _fail(str(exc)) from exc
            for d in res.directories:
                if not d.ok:
                    typer.echo(f"{d.name}: FAILED - {d.error}")
                    continue
                typer.echo(
                    f"{d.name}: {d.computers} computers, {d.enabled} enabled, {d.stale} stale, "
                    f"{d.disabled} disabled, {d.domain_controllers} domain controllers"
                    + (" (TRUNCATED at the cap)" if d.truncated else "")
                )
            typer.echo(
                f"expected hosts: {res.total_expected} ({len(res.new_hosts)} new, "
                f"{len(res.disappeared_hosts)} gone"
                + (f", {res.retained_hosts} kept from earlier syncs" if res.retained_hosts else "")
                + f"); domain controller proposals: {res.dc_facts_proposed}"
            )
            if res.first_inventory:
                typer.echo("  (first inventory of this operation)")
            elif res.new_hosts:
                typer.echo(f"  new: {', '.join(res.new_hosts)}")
            if res.disappeared_hosts:
                typer.echo(f"  gone: {', '.join(res.disappeared_hosts)}")
            for ex in res.excluded:
                typer.echo(f"  left out: {ex.host} [{ex.directory}] {'+'.join(ex.reasons)}")
            for note in res.notes:
                typer.echo(f"  note: {note}")

    _run(go)


@inventory_app.command("show")
def inventory_show(operation: OperationOpt, config: ConfigOpt = None) -> None:
    """Endpoint coverage per data source: reporting vs inventoried hosts, and who is missing."""
    settings = load_settings(config)

    async def go() -> None:
        async with _db(settings) as sessions, sessions() as session:
            op = await operations.get_operation(session, operation)
            rows = await inventory_coverage(session, op)
            found = await find_inventory(session, str(op.id))
            inv = None if found is None else HostInventory.model_validate(found.node.props)
            if found is not None and found.source is not None:
                typer.echo(
                    f"inventory inherited from operation {found.source['operation']} "
                    f"(imported {found.source['imported_at']})"
                )
            if inv is not None and inv.origins:
                counts: dict[str, int] = {}
                for origins in inv.origins.values():
                    for name in origins:
                        counts[name] = counts.get(name, 0) + 1
                manual = len(inv.hosts) - len(inv.origins)
                parts = [f"{n}={c}" for n, c in sorted(counts.items())]
                if manual:
                    parts.append(f"file={manual}")
                typer.echo(f"inventory: {len(inv.hosts)} hosts ({', '.join(parts)})")
                if inv.domain_controllers:
                    typer.echo(f"  domain controllers: {', '.join(inv.domain_controllers)}")

            def label(host: str) -> str:
                if inv is None or host not in inv.origins:
                    return host
                tags = list(inv.origins[host]) + (["DC"] if host in inv.domain_controllers else [])
                return f"{host} [{', '.join(tags)}]"

            if not rows:
                typer.echo("no endpoint data sources (run discovery)")
            for r in rows:
                if r.inventoried is None:
                    typer.echo(f"{r.dataset}: {r.reporting} hosts reporting, inventory unknown")
                    continue
                typer.echo(
                    f"{r.dataset}: {r.reporting} reporting, {r.covered}/{r.inventoried} "
                    f"inventoried hosts covered"
                )
                if r.missing:
                    typer.echo(f"  missing: {', '.join(label(h) for h in r.missing)}")

    _run(go)


@sensor_app.command("list")
def sensor_list(operation: OperationOpt, config: ConfigOpt = None) -> None:
    """Sensor visibility map: what each probe is known to see."""
    settings = load_settings(config)

    async def go() -> None:
        async with _db(settings) as sessions, sessions() as session:
            op = await operations.get_operation(session, operation)
            for node in await graph_store.nodes(
                session, graph=Graph.ENV, scope=str(op.id), kind="sensor"
            ):
                p = node.props
                typer.echo(
                    f"{p['name']:20} {p['sensor_kind']:9} cluster={p.get('cluster') or '(local)':10} "
                    f"segment={p.get('segment') or '?':10} "
                    f"direction={p['direction']:12} tls={p['tls_visibility']:9} tap={p['tap_mode']:8} "
                    f"retention meta/pcap={p.get('retention_meta_days') or '?'}/{p.get('retention_pcap_days') or '?'} d "
                    f"community_id={'yes' if p['community_id'] else 'no'}"
                )

    _run(go)


def _range(time_from: str | None, time_to: str | None) -> TimeRange | None:
    if not time_from or not time_to:
        return None
    return TimeRange(start=_parse_ts(time_from), end=_parse_ts(time_to))


@baseline_app.command("compute")
def baseline_compute(
    operation: OperationOpt,
    label: Annotated[str, typer.Option("--label")] = "reference",
    time_from: Annotated[str | None, typer.Option("--from")] = None,
    time_to: Annotated[str | None, typer.Option("--to")] = None,
    source: SourcesOpt = None,
    config: ConfigOpt = None,
) -> None:
    """Compute a baseline (top talkers, services, destinations, DNS, TLS, auth, processes).

    Every source in scope gets its own baseline; the primary source's is the main one."""
    settings = load_settings(config)

    async def go() -> None:
        async with runtime(settings) as deps:
            async with deps.sessions() as session:
                op = await operations.get_operation(session, operation)
            try:
                result = await compute_baseline(
                    deps, op, label=label, window=_range(time_from, time_to), sources=source
                )
            except SourceError as exc:
                raise _fail(str(exc)) from exc
            parts: list[tuple[str, Baseline | SourceBaseline]] = [
                (f"[{result.source}] " if result.source else "", result),
                *((f"[{name}] ", part) for name, part in result.by_source.items()),
            ]
            for prefix, part in parts:
                for name, rows in part.sections.items():
                    top = ", ".join(f"{k} x{n}" for k, n in rows[:3])
                    typer.echo(f"{prefix}{name:18} {len(rows):>4} keys   top: {top}")
                for name, why in part.skipped.items():
                    typer.echo(f"{prefix}{name:18} skipped: {why}")

    _run(go)


@baseline_app.command("diff")
def baseline_diff(
    operation: OperationOpt,
    reference: Annotated[str, typer.Option("--reference")] = "reference",
    current: Annotated[str, typer.Option("--current")] = "current",
    create_mission: Annotated[
        bool, typer.Option("--create-mission", help="Open a mission for the top anomalies")
    ] = False,
    top: Annotated[int, typer.Option("--top")] = 10,
    config: ConfigOpt = None,
) -> None:
    """Anomalies of one baseline against another; optionally open a mission for them."""
    settings = load_settings(config)

    async def go() -> None:
        async with runtime(settings) as deps:
            async with deps.sessions() as session:
                op = await operations.get_operation(session, operation)
                nodes = {
                    n.dedup_key: Baseline.model_validate(n.props)
                    for n in await graph_store.nodes(
                        session, graph=Graph.ENV, scope=str(op.id), kind="baseline"
                    )
                }
                terrain = [
                    KeyTerrain.model_validate(n.props)
                    for n in await graph_store.nodes(
                        session, graph=Graph.ENV, scope=str(op.id), kind="key_terrain"
                    )
                ]
            if reference.lower() not in nodes or current.lower() not in nodes:
                raise _fail(f"baselines available: {', '.join(nodes) or 'none'}")
            anomalies = baseline_diff_fn(nodes[reference.lower()], nodes[current.lower()], terrain)
            for note in baseline_diff_notes(nodes[reference.lower()], nodes[current.lower()]):
                typer.echo(f"note: {note}")
            for a in anomalies[:top]:
                typer.echo(f"[{a.score:>6}] {a.describe()}")
            typer.echo(f"{len(anomalies)} anomalies")
            if create_mission and anomalies:
                mission = await deps.hunt.create_mission(
                    op,
                    title=f"Anomalie względem baseline'u ({reference} → {current})",
                    input_text=anomaly_mission_input(anomalies[:top]),
                    input_kind="anomaly",
                    actor=_actor(),
                )
                typer.echo(f"created mission {mission.id} (run it with: ogar mission resume)")

    _run(go)


EntityOpt = Annotated[str, typer.Option("--entity", help="IP address or host.name")]


def _echo_profile(profile: AssetProfile) -> None:
    typer.echo(
        f"{profile.entity_kind} {profile.entity}  label={profile.label}  "
        f"window {profile.window_from} .. {profile.window_to}"
    )
    for src, facets in profile.sources.items():
        for name, rows in facets.items():
            cut = "  TRUNCATED" if f"{src}/{name}" in profile.truncated else ""
            top = ", ".join(f"{k} x{n}" for k, n in rows[:3])
            typer.echo(f"[{src}] {name:18} {len(rows):>4} keys{cut}   top: {top}")
    for key, why in profile.skipped.items():
        typer.echo(f"{key:28} skipped: {why}")


def _echo_profile_diff(diff: ProfileDiff, top: int = 15) -> None:
    typer.echo(
        f"{diff.entity}: reference {diff.reference_label!r} "
        f"({diff.reference_window[0]} .. {diff.reference_window[1]}) vs "
        f"{diff.current_window[0]} .. {diff.current_window[1]}"
    )
    for d in diff.facets:
        head = f"[{d.source}] {d.facet}: {d.keys_now} keys now, {d.keys_reference} in reference"
        typer.echo(head)
        for title, rows in (("new", d.new), ("possibly new", d.possibly_new), ("gone", d.gone)):
            if rows:
                shown = ", ".join(f"{k} x{n}" for k, n in rows[:top])
                more = f" (+{len(rows) - top} more)" if len(rows) > top else ""
                typer.echo(f"    {title}: {shown}{more}")
    for key, why in diff.uncertain.items():
        typer.echo(f"uncertain {key}: {why}")
    for key, why in diff.not_compared.items():
        typer.echo(f"not compared {key}: {why}")


@baseline_app.command("asset-compute")
def baseline_asset_compute(
    operation: OperationOpt,
    entity: EntityOpt,
    label: Annotated[str, typer.Option("--label")] = "reference",
    time_from: Annotated[str | None, typer.Option("--from")] = None,
    time_to: Annotated[str | None, typer.Option("--to")] = None,
    source: SourcesOpt = None,
    config: ConfigOpt = None,
) -> None:
    """Compute and store the behaviour profile of one IP address or host over a window."""
    settings = load_settings(config)

    async def go() -> None:
        async with runtime(settings) as deps:
            async with deps.sessions() as session:
                op = await operations.get_operation(session, operation)
            try:
                profile = await compute_asset_profile(
                    deps,
                    op,
                    entity,
                    label=label,
                    window=_range(time_from, time_to),
                    sources=source,
                )
            except (SourceError, ValueError) as exc:
                raise _fail(str(exc)) from exc
            _echo_profile(profile)

    _run(go)


@baseline_app.command("asset-show")
def baseline_asset_show(
    operation: OperationOpt,
    entity: EntityOpt,
    label: Annotated[str, typer.Option("--label")] = "reference",
    config: ConfigOpt = None,
) -> None:
    """Show a stored behaviour profile of an IP address or host."""
    settings = load_settings(config)

    async def go() -> None:
        async with runtime(settings) as deps:
            async with deps.sessions() as session:
                op = await operations.get_operation(session, operation)
            try:
                profile = await load_profile(deps, op, entity, label)
            except ValueError as exc:
                raise _fail(str(exc)) from exc
            if profile is None:
                raise _fail(f"no profile {label!r} stored for {entity}")
            _echo_profile(profile)

    _run(go)


@baseline_app.command("asset-diff")
def baseline_asset_diff(
    operation: OperationOpt,
    entity: EntityOpt,
    label: Annotated[str, typer.Option("--label", help="Label of the stored reference")] = (
        "reference"
    ),
    time_from: Annotated[str | None, typer.Option("--from")] = None,
    time_to: Annotated[str | None, typer.Option("--to")] = None,
    config: ConfigOpt = None,
) -> None:
    """Compare the current window of an IP address or host with its stored reference."""
    settings = load_settings(config)

    async def go() -> None:
        async with runtime(settings) as deps:
            async with deps.sessions() as session:
                op = await operations.get_operation(session, operation)
            try:
                reference = await load_profile(deps, op, entity, label)
                if reference is None:
                    raise _fail(f"no profile {label!r} stored for {entity}: run asset-compute")
                current = (
                    await measure_asset(
                        deps,
                        op,
                        entity,
                        QueryContext(operation=op, actor=ASSET_PROFILER),
                        label="current",
                        window=_range(time_from, time_to),
                    )
                ).profile
            except (SourceError, ValueError) as exc:
                raise _fail(str(exc)) from exc
            _echo_profile_diff(compare_profiles(reference, current))

    _run(go)


@mission_app.command("resume")
def mission_resume(
    operation: OperationOpt,
    mission: MissionOpt,
    out: Annotated[Path | None, typer.Option("--out")] = None,
    config: ConfigOpt = None,
) -> None:
    """Run an existing open mission (from coverage gaps, anomalies or the UI) to a report."""
    settings = load_settings(config)

    async def go() -> None:
        async with runtime(settings) as deps:
            async with deps.sessions() as session:
                op = await operations.get_operation(session, operation)
            mission_id = uuid.UUID(mission)
            if not (await deps.hunt.snapshot(mission_id)).of("hypothesis"):
                await roles.run_intake(deps, op, mission_id)
            try:
                run = await run_mission(deps, op, mission_id)
            except MissionBusyError as exc:
                raise _fail(str(exc)) from exc
            report = await build_report(deps, op, mission_id)
            target = out or Path("var/reports") / f"{mission_id}.md"
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(report, encoding="utf-8")
            typer.echo(
                f"closed: wakes={run.planner_wakes} intents={run.intents_run}; report: {target}"
            )

    _run(go)


@mission_app.command("recover")
def mission_recover(operation: OperationOpt, config: ConfigOpt = None) -> None:
    """Mark missions nobody drives any more (server restarted, process killed) as failed.

    Decided by the mission lease: a mission another process is running is left alone."""
    settings = load_settings(config)

    async def go() -> None:
        async with runtime(settings) as deps:
            async with deps.sessions() as session:
                op = await operations.get_operation(session, operation)
            done = await recover_interrupted(deps, op.id)
            for item in done:
                typer.echo(f"{item.mission_id}  failed ({item.intents_failed} running intent(s))")
            if not done:
                typer.echo("no interrupted missions")

    _run(go)


@mission_app.command("chat")
def mission_chat(
    operation: OperationOpt, mission: MissionOpt, message: str, config: ConfigOpt = None
) -> None:
    """Ask the mainagent about a mission, or have it add a hypothesis / hint / lead decision."""
    settings = load_settings(config)

    async def go() -> None:
        async with runtime(settings) as deps:
            async with deps.sessions() as session:
                op = await operations.get_operation(session, operation)
            reply, actions = await mainagent.chat(
                deps, op, uuid.UUID(mission), message, analyst=_actor()
            )
            for action in actions:
                typer.echo(
                    f"  * {action}"
                    if isinstance(action, str)
                    else f"  * follow-up: {action['title']}\n      {action['input_text']}"
                )
            typer.echo(reply)

    _run(go)


def _report(
    operation: str, config: Path | None, kind: str, out: Path | None, hours: int = 24
) -> None:
    settings = load_settings(config)

    async def go() -> None:
        async with runtime(settings) as deps:
            async with deps.sessions() as session:
                op = await operations.get_operation(session, operation)
            stamp = f"{datetime.now(UTC):%Y%m%d-%H%M}"
            if kind == "handover":
                target = out or Path("var/reports") / f"{op.name}-handover-{stamp}.zip"
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(await dco_reports.handover_package(deps, op))
            else:
                text = await {
                    "sitrep": lambda: dco_reports.sitrep(deps, op, hours=hours),
                    "final": lambda: dco_reports.final_report(deps, op),
                    "aar": lambda: dco_reports.aar(deps, op),
                }[kind]()
                target = out or Path("var/reports") / f"{op.name}-{kind}-{stamp}.md"
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(text, encoding="utf-8")
            typer.echo(str(target))

    _run(go)


@report_app.command("sitrep")
def report_sitrep(
    operation: OperationOpt,
    hours: Annotated[int, typer.Option("--hours")] = 24,
    out: Annotated[Path | None, typer.Option("--out")] = None,
    config: ConfigOpt = None,
) -> None:
    """Daily situation report of the operation."""
    _report(operation, config, "sitrep", out, hours)


@report_app.command("final")
def report_final(
    operation: OperationOpt,
    out: Annotated[Path | None, typer.Option("--out")] = None,
    config: ConfigOpt = None,
) -> None:
    _report(operation, config, "final", out)


@report_app.command("handover")
def report_handover(
    operation: OperationOpt,
    out: Annotated[Path | None, typer.Option("--out")] = None,
    config: ConfigOpt = None,
) -> None:
    """Handover package (ZIP) for the network owner / SOC."""
    _report(operation, config, "handover", out)


@report_app.command("aar")
def report_aar(
    operation: OperationOpt,
    out: Annotated[Path | None, typer.Option("--out")] = None,
    config: ConfigOpt = None,
) -> None:
    _report(operation, config, "aar", out)


@emulation_app.command("tests")
def emulation_tests(
    technique: Annotated[str | None, typer.Option("--technique")] = None,
    operation: OptionalOperationOpt = None,
    no_prereqs: Annotated[
        bool,
        typer.Option("--no-prereqs", help="Only self-contained tests (no prerequisites)"),
    ] = False,
    config: ConfigOpt = None,
) -> None:
    """Available emulation tests (built-in lab set + offline Atomic Red Team) and allowed hosts.

    A test marked `prereq` has prerequisites OGAR does not run. A test marked `fetch` downloads
    a script or file from the internet (the executor command, or an install step OGAR does not
    run): on an air-gapped lab that file has to already be on the host."""
    settings = load_settings(config)

    async def check() -> Operation | None:
        async with runtime(settings) as deps:
            return await _check_operation(deps, operation)

    op = _run(check) if operation else None
    hosts = ", ".join(
        f"{h.name} ({h.runner}:{h.target}, {h.platform})" for h in settings.emulation.hosts
    )
    typer.echo(f"allowed hosts: {hosts or 'NONE - emulation is disabled'}")
    if op is not None:
        allowed = "emulation.run" in op.scope.allowed_actions
        typer.echo(f"operation {op.name}: emulation.run {'allowed' if allowed else 'NOT in scope'}")
    for test in load_tests(settings.emulation.atomics_path):
        if technique and test.technique_id.upper() != technique.upper():
            continue
        if no_prereqs and test.has_prerequisites:
            continue
        typer.echo(
            f"{test.guid[:8]}  {test.technique_id:10} {','.join(test.platforms):14} "
            f"{'prereq' if test.has_prerequisites else '-':7} "
            f"{'fetch' if test.fetches_remote else '-':5} {test.name}"
        )


@emulation_app.command("request")
def emulation_request(
    operation: OperationOpt,
    mission: MissionOpt,
    candidate: str,
    test: Annotated[str, typer.Option("--test", help="Test guid prefix or technique id")],
    host: Annotated[str, typer.Option("--host", help="Host name from emulation.hosts")],
    arg: Annotated[list[str] | None, typer.Option("--arg", help="name=value test argument")] = None,
    config: ConfigOpt = None,
) -> None:
    """Request an emulation test for a detection candidate (runs only after approval)."""
    settings = load_settings(config)
    arguments = dict(a.split("=", 1) for a in arg or [] if "=" in a)

    async def go() -> None:
        async with runtime(settings) as deps:
            async with deps.sessions() as session:
                op = await operations.get_operation(session, operation)
            try:
                row = await request_emulation(
                    deps, op, uuid.UUID(mission), candidate, test_ref=test, host_name=host,
                    arguments=arguments, actor=_actor(),
                )  # fmt: skip
            except (EmulationError, ActionError) as exc:
                raise _fail(str(exc)) from exc
            typer.echo(f"requested {row.id} (pending approval): {row.summary}")
            typer.echo(f"  command: {row.params['command']}")

    _run(go)


@emulation_app.command("scenario")
def emulation_scenario(
    operation: OperationOpt,
    test: Annotated[str, typer.Option("--test", help="Test guid prefix or technique id")],
    host: Annotated[str, typer.Option("--host", help="Host name from emulation.hosts")],
    arg: Annotated[list[str] | None, typer.Option("--arg", help="name=value test argument")] = None,
    note: Annotated[str, typer.Option("--note", help="Why this run (shown in the request)")] = "",
    keep_artifacts: Annotated[
        bool,
        typer.Option("--keep-artifacts", help="Skip the test's cleanup (a step of a chain)"),
    ] = False,
    config: ConfigOpt = None,
) -> None:
    """Request an emulation test that is not tied to a detection: ground truth for hunts.
    Lab allowlist and approval gate as for `emulation request`."""
    settings = load_settings(config)
    arguments = dict(a.split("=", 1) for a in arg or [] if "=" in a)

    async def go() -> None:
        async with runtime(settings) as deps:
            async with deps.sessions() as session:
                op = await operations.get_operation(session, operation)
            try:
                row = await request_scenario(
                    deps, op, test_ref=test, host_name=host, arguments=arguments, note=note,
                    keep_artifacts=keep_artifacts, actor=_actor(),
                )  # fmt: skip
            except (EmulationError, ActionError) as exc:
                raise _fail(str(exc)) from exc
            typer.echo(f"requested {row.id} (pending approval): {row.summary}")
            typer.echo(f"  command: {row.params['command']}")

    _run(go)


@emulation_app.command("verify")
def emulation_verify(operation: OperationOpt, action_id: str, config: ConfigOpt = None) -> None:
    """After an approved emulation ran: did the detection fire? Prints detected / missed."""
    settings = load_settings(config)

    async def go() -> None:
        async with runtime(settings) as deps:
            async with deps.sessions() as session:
                op = await operations.get_operation(session, operation)
            assert deps.actuator is not None
            row = next((a for a in await deps.actuator.list(op.id) if str(a.id) == action_id), None)
            if row is None or row.kind != "emulation.run":
                raise _fail("emulation action not found")
            result = await verify_emulation(deps, op, row, actor=_actor())
            typer.echo(
                f"{result.verdict.upper()}: {result.test_name} on {result.host} "
                f"-> {result.hits} hit(s) (ledger {result.ledger_id})"
                + (f" | {result.note}" if result.note else "")
            )

    _run(go)


@detection_app.command("stage")
def detection_stage(
    mission: MissionOpt,
    candidate: str,
    stage: str,
    operation: OptionalOperationOpt = None,
    config: ConfigOpt = None,
) -> None:
    """Set the lifecycle stage: requirements | build | tuning | runbook | production."""
    settings = load_settings(config)
    if stage not in detection_review.STAGES:
        raise _fail(f"stage must be one of {', '.join(detection_review.STAGES)}")

    async def go() -> None:
        async with runtime(settings) as deps:
            await _check_operation(deps, operation, uuid.UUID(mission))
            try:
                node = await find_candidate(deps, uuid.UUID(mission), candidate)
            except PublishError as exc:
                raise _fail(str(exc)) from exc
            owner = (await deps.hunt.get_mission(uuid.UUID(mission))).operation_id
            props = await detection_review.set_stage(
                deps,
                node,
                stage,  # type: ignore[arg-type]
                actor=_actor(),
                operation_id=owner,
            )
            typer.echo(f"{candidate}: stage {props.stage}")

    _run(go)


@detection_app.command("feedback")
def detection_feedback(
    operation: OperationOpt,
    mission: MissionOpt,
    candidate: str,
    verdict: Annotated[str, typer.Option("--verdict", help="tp | fp")],
    count: Annotated[int, typer.Option("--count")] = 1,
    comment: Annotated[str | None, typer.Option("--comment")] = None,
    config: ConfigOpt = None,
) -> None:
    """Record analyst feedback on a detection's alerts (true / false positives)."""
    settings = load_settings(config)
    if verdict not in ("tp", "fp"):
        raise _fail("verdict must be tp or fp")

    async def go() -> None:
        async with runtime(settings) as deps:
            async with deps.sessions() as session:
                op = await operations.get_operation(session, operation)
            try:
                node = await find_candidate(deps, uuid.UUID(mission), candidate)
            except PublishError as exc:
                raise _fail(str(exc)) from exc
            await detection_review.add_feedback(
                deps, op, node, verdict="true_positive" if verdict == "tp" else "false_positive",
                count=count, comment=comment, actor=_actor(),
            )  # fmt: skip
            typer.echo("feedback recorded")

    _run(go)


@detection_app.command("review")
def detection_review_cmd(
    operation: OperationOpt,
    as_json: Annotated[bool, typer.Option("--json")] = False,
    config: ConfigOpt = None,
) -> None:
    """Detection Review: per-rule metrics and maturity indicators."""
    settings = load_settings(config)

    async def go() -> None:
        async with runtime(settings) as deps:
            async with deps.sessions() as session:
                op = await operations.get_operation(session, operation)
            summary = await detection_review.review(deps, op)
        if as_json:
            _echo_json(summary.model_dump())
            return
        typer.echo(
            f"{'id':8} {'kind':8} {'stage':12} {'valid':5} {'emul':8} {'repo':8} {'bt hits':>7} {'bt fp':>6} {'alerts':>6} {'tp/fp':>7} {'h→rule':>7}  title"
        )
        for r in summary.rules:
            typer.echo(
                f"{r.candidate:8} {r.kind:8} {r.stage:12} {'yes' if r.validated else 'no':5} {r.emulation:8} "
                f"{r.published:8} {r.backtest_hits:>7} {r.backtest_fp_ratio:>6} "
                f"{r.alerts if r.alerts is not None else '-':>6} {f'{r.true_positives}/{r.false_positives}':>7} "
                f"{r.hours_hypothesis_to_candidate if r.hours_hypothesis_to_candidate is not None else '-':>7}  {r.title}{f'  [source: {r.source}]' if r.source else ''}"
            )
        _echo_json(summary.indicators)

    _run(go)


@mission_app.command("rerun")
def mission_rerun(
    operation: OperationOpt,
    mission: MissionOpt,
    time_from: Annotated[str, typer.Option("--from")],
    time_to: Annotated[str, typer.Option("--to")],
    config: ConfigOpt = None,
) -> None:
    """Re-run a mission's hypotheses on a new time window and diff against the original."""
    settings = load_settings(config)

    async def go() -> None:
        async with runtime(settings) as deps:
            async with deps.sessions() as session:
                op = await operations.get_operation(session, operation)
            window = TimeRange(start=_parse_ts(time_from), end=_parse_ts(time_to))
            try:
                new = await recurring.clone_for_window(
                    deps, op, uuid.UUID(mission), window, actor=_actor()
                )
            except HuntError as exc:
                raise _fail(str(exc)) from exc
            typer.echo(f"mission {new.id}")
            await run_mission(deps, op, new.id)
            await build_report(deps, op, new.id)
            await memory_store.remember_mission(deps, new.id)
            typer.echo((await recurring.diff_missions(deps, uuid.UUID(mission), new.id)).render())

    _run(go)


@mission_app.command("diff")
def mission_diff(previous: str, current: str, config: ConfigOpt = None) -> None:
    """What changed between two runs of the same hunt."""
    settings = load_settings(config)

    async def go() -> None:
        async with runtime(settings) as deps:
            typer.echo(
                (
                    await recurring.diff_missions(deps, uuid.UUID(previous), uuid.UUID(current))
                ).render()
            )

    _run(go)


@schedule_app.command("add")
def schedule_add(
    operation: OperationOpt,
    mission: MissionOpt,
    every_hours: Annotated[int, typer.Option("--every-hours")] = 24,
    window_hours: Annotated[int, typer.Option("--window-hours")] = 24,
    config: ConfigOpt = None,
) -> None:
    """Re-run a mission every N hours on a sliding window."""
    settings = load_settings(config)

    async def go() -> None:
        async with runtime(settings) as deps:
            async with deps.sessions() as session:
                op = await operations.get_operation(session, operation)
            row = await recurring.add_schedule(
                deps,
                op,
                uuid.UUID(mission),
                interval_hours=every_hours,
                window_hours=window_hours,
                actor=_actor(),
            )
            typer.echo(f"schedule {row.id}: every {every_hours} h over the last {window_hours} h")

    _run(go)


@schedule_app.command("run-due")
def schedule_run_due(config: ConfigOpt = None) -> None:
    """Run every schedule that is due (call from cron / a systemd timer).

    Safe to overlap: a schedule is claimed before it runs. SIGTERM stops after releasing the
    claim, so the next call picks the slot up again.
    """
    settings = load_settings(config)

    async def go() -> None:
        task = asyncio.current_task()
        assert task is not None
        asyncio.get_running_loop().add_signal_handler(signal.SIGTERM, task.cancel)
        async with runtime(settings) as deps:
            due = await recurring.due_schedules(deps)
            typer.echo(f"{len(due)} schedule(s) due")
            for schedule in due:
                async with deps.sessions() as session:
                    op = await operations.get_operation(session, schedule.operation_id)
                window = recurring.schedule_window(schedule, op)
                if window is None:
                    typer.echo(f"  {schedule.id}: outside the operation window, skipped")
                    continue
                previous_run = schedule.last_run_at
                if not await recurring.claim_schedule(deps, schedule):
                    typer.echo(f"  {schedule.id}: already being run elsewhere, skipped")
                    continue
                try:
                    new = await recurring.clone_for_window(
                        deps, op, schedule.mission_id, window, actor=recurring.SCHEDULER
                    )
                    await run_mission(deps, op, new.id)
                    await build_report(deps, op, new.id)
                    await memory_store.remember_mission(deps, new.id)
                except asyncio.CancelledError:
                    await asyncio.shield(
                        recurring.release_schedule(deps, schedule, previous_run, reason="sigterm")
                    )
                    typer.echo(f"  {schedule.id}: interrupted by SIGTERM, slot released")
                    raise
                except Exception:
                    await recurring.release_schedule(deps, schedule, previous_run, reason="error")
                    raise
                previous = schedule.last_mission_id or schedule.mission_id
                diff = await recurring.diff_missions(deps, previous, new.id)
                await recurring.mark_run(deps, schedule.id, new.id)
                typer.echo(
                    f"  {schedule.id}: mission {new.id}\n    "
                    + diff.render().replace("\n", "\n    ")
                )
                if diff.new_findings or diff.new_entities:
                    await deps.hunt.record_lead(
                        new.id, text="Recurring hunt found something new: " + diff.render(),
                        actor=recurring.SCHEDULER, source="schedule",
                    )  # fmt: skip

    try:
        _run(go)
    except asyncio.CancelledError:
        raise typer.Exit(code=143) from None


def _echo_sync(result: alert_queue.SyncResult) -> None:
    if result.busy:
        typer.echo("busy: another run holds this operation's alert queue")
        return
    typer.echo(
        f"{result.groups} group(s): {result.new} new, {result.updated} updated, "
        f"{result.reopened} reopened ({result.queries} query/queries)"
    )
    if result.dispositions:
        typer.echo(
            f"  {result.incidents} incident(s); first sieve: "
            + ", ".join(f"{n} {name}" for name, n in result.dispositions.items() if n)
        )
    for error in result.errors:
        typer.secho(f"  query failed: {error}", fg=typer.colors.YELLOW)
    for warning in result.warnings:
        typer.secho(f"  note: {warning}", fg=typer.colors.YELLOW)


def _echo_queue(run: alert_queue.QueueRun) -> None:
    if run.busy:
        typer.echo("busy: another run holds this operation's alert queue; nothing triaged")
        return
    if run.sync is not None:
        _echo_sync(run.sync)
    for o in run.triaged:
        label = alert_queue.VERDICT_LABEL.get(o.verdict or "", o.verdict)
        detail = o.error if o.state == "failed" else f"{label}: {o.verdict_reason}"
        typer.echo(f"  {o.ref}  {o.state:8} {o.signature} @ {o.entity}  mission {o.mission_id}")
        typer.echo(f"      {detail}")
    for inc in run.incidents:
        typer.echo(
            f"  incident {inc.incident}: {inc.size} group(s) on {inc.entity}, one mission "
            f"{inc.mission_id}"
        )
    for sk in run.skipped:
        typer.echo(f"  {sk.ref}  skipped ({sk.reason}): {sk.signature} @ {sk.entity}")
    if run.sieved:
        typer.echo(f"{run.sieved} new group(s) left alone by the first sieve (see `alerts list`)")
    typer.echo(
        f"triaged {len(run.incidents) or len(run.triaged)} incident mission(s) "
        f"({len(run.triaged)} group(s)); {run.day_used}/{run.day_max} in the last 24 h"
    )
    if run.proposed_facts:
        typer.echo(
            f"proposed {len(run.proposed_facts)} fact(s) from recurrence: "
            + ", ".join(run.proposed_facts)
            + " (ogar asset fact list --status proposed)"
        )


@alerts_app.command("sync")
def alerts_sync(operation: OperationOpt, config: ConfigOpt = None) -> None:
    """Read the alerts of the operation window into alert groups (read-only)."""
    settings = load_settings(config)

    async def go() -> None:
        async with runtime(settings) as deps:
            async with deps.sessions() as session:
                op = await operations.get_operation(session, operation)
            try:
                _echo_sync(await alert_queue.sync(deps, op, _actor()))
            except alerts.AlertError as exc:
                raise _fail(str(exc)) from exc

    _run(go)


@alerts_app.command("list")
def alerts_list(
    operation: OperationOpt,
    state: Annotated[
        str | None, typer.Option("--state", help="new | triaging | triaged | failed")
    ] = None,
    disposition: Annotated[
        str | None,
        typer.Option(
            "--disposition",
            help="to_triage | emulation | known_incident | expected | recurring (first sieve)",
        ),
    ] = None,
    limit: Annotated[int, typer.Option("--limit")] = 100,
    config: ConfigOpt = None,
) -> None:
    """Alert groups in queue order: to triage first (by score), then what the first sieve left
    alone, then triaged. Columns: id, severity, state, disposition, score, verdict, count, last
    seen, incident, signature @ entity, mission."""
    settings = load_settings(config)

    async def go() -> None:
        async with _db(settings) as sessions:
            async with sessions() as session:
                op = await operations.get_operation(session, operation)
            if disposition is not None and disposition not in DISPOSITIONS:
                raise _fail(f"--disposition: {' | '.join(DISPOSITIONS)}")
            found = await alert_queue.list_groups(
                sessions, op, state=state, disposition=disposition, limit=limit
            )
        for g in found:
            p = g.props
            last = (alert_queue.parse_ts(p.last_seen) or datetime.now(UTC)).strftime(
                "%Y-%m-%d %H:%M"
            )
            verdict = alert_queue.VERDICT_LABEL.get(p.verdict or "", "-")
            typer.echo(
                f"{g.ref}  {p.severity:8} {p.state:8} {alert_queue.group_disposition(g):14} "
                f"{alert_queue.group_score(g):>4} {verdict:19} {p.count:>6}  "
                f"{last}  {(p.incident_id or '-')[:8]}  {p.signature} @ {p.entity}  "
                f"mission={(p.mission_id or '-')[:8]}"
            )

    _run(go)


@alerts_app.command("triage")
@alerts_app.command("next")
def alerts_triage(
    operation: OperationOpt,
    limit: Annotated[
        int | None,
        typer.Option("--limit", min=1, help="At most N incidents (never above the budget)"),
    ] = None,
    config: ConfigOpt = None,
) -> None:
    """Sync, then triage the most urgent alert incidents to triage within the budgets: one
    mission per incident (groups of one host starting close together), one at a time. Groups the
    first sieve left alone (emulation, known incident, expected, recurring) are skipped; triage
    them by hand with `triage-one` / `triage-incident`."""
    settings = load_settings(config)

    async def go() -> None:
        async with runtime(settings) as deps:
            async with deps.sessions() as session:
                op = await operations.get_operation(session, operation)
            try:
                _echo_queue(await alert_queue.triage_next(deps, op, _actor(), limit))
            except alerts.AlertError as exc:
                raise _fail(str(exc)) from exc

    _run(go)


@alerts_app.command("triage-one")
def alerts_triage_one(
    operation: OperationOpt,
    group: Annotated[str, typer.Argument(help="Alert group id (8-hex prefix from `alerts list`)")],
    config: ConfigOpt = None,
) -> None:
    """Triage one group now, as yourself (outside the queue's budgets)."""
    settings = load_settings(config)

    async def go() -> None:
        async with runtime(settings) as deps:
            async with deps.sessions() as session:
                op = await operations.get_operation(session, operation)
            try:
                _echo_queue(await alert_queue.triage_one(deps, op, group, _actor()))
            except alerts.AlertError as exc:
                raise _fail(str(exc)) from exc

    _run(go)


@alerts_app.command("triage-incident")
def alerts_triage_incident(
    operation: OperationOpt,
    incident: Annotated[str, typer.Argument(help="Alert incident id (prefix; see `alerts list`)")],
    config: ConfigOpt = None,
) -> None:
    """Triage a whole alert incident now, with one mission, as yourself (outside the queue's
    budgets, whatever the first sieve said)."""
    settings = load_settings(config)

    async def go() -> None:
        async with runtime(settings) as deps:
            async with deps.sessions() as session:
                op = await operations.get_operation(session, operation)
            try:
                _echo_queue(await alert_queue.triage_incident(deps, op, incident, _actor()))
            except alerts.AlertError as exc:
                raise _fail(str(exc)) from exc

    _run(go)


@alerts_app.command("run-due")
def alerts_run_due(config: ConfigOpt = None) -> None:
    """Sync and triage the queue of every rolling-window operation that has alerts in scope
    (call from cron / a systemd timer). Safe to overlap: one run per operation at a time."""
    settings = load_settings(config)

    async def go() -> None:
        task = asyncio.current_task()
        assert task is not None
        asyncio.get_running_loop().add_signal_handler(signal.SIGTERM, task.cancel)
        if not settings.alerts.enabled:
            typer.echo("alerts.enabled is false: nothing to do")
            return
        async with runtime(settings) as deps:
            async with deps.sessions() as session:
                ops = [
                    o
                    for o in await operations.list_operations(session)
                    if o.scope.window_days is not None
                ]
            typer.echo(f"{len(ops)} rolling-window operation(s)")
            for op in ops:
                try:
                    if not await alerts.alert_fields(deps.query, op):
                        typer.echo(f"  {op.name}: no alert indices in scope, skipped")
                        continue
                    typer.echo(f"  {op.name}:")
                    _echo_queue(await alert_queue.triage_next(deps, op, alert_queue.ALERT_TRIAGE))
                except (alerts.AlertError, SourceError, BackendError) as exc:
                    typer.secho(f"  {op.name}: {exc}", fg=typer.colors.YELLOW)

    try:
        _run(go)
    except asyncio.CancelledError:
        raise typer.Exit(code=143) from None


@memory_app.command("remember")
def memory_remember(mission: MissionOpt, config: ConfigOpt = None) -> None:
    """Store what a closed mission established in the hunt memory."""
    settings = load_settings(config)

    async def go() -> None:
        async with runtime(settings) as deps:
            typer.echo(
                f"{await memory_store.remember_mission(deps, uuid.UUID(mission))} new memories"
            )

    _run(go)


@memory_app.command("recall")
def memory_recall(
    query: str, k: Annotated[int, typer.Option("-k")] = 5, config: ConfigOpt = None
) -> None:
    """What do past hunts say about this?"""
    settings = load_settings(config)

    async def go() -> None:
        async with runtime(settings) as deps:
            for m in await memory_store.recall(deps, query, k=k):
                typer.echo(
                    f"[{m.score:>5}] {m.kind:10} {m.text[:160]}  ({m.meta.get('mission', '?')})"
                )

    _run(go)


@user_app.command("add")
def user_add(
    name: str,
    role: Annotated[
        str, typer.Option("--role", help="viewer | analyst | lead | admin")
    ] = "analyst",
    config: ConfigOpt = None,
) -> None:
    """Create an API TOKEN for scripts and automation (printed once).

    This is not a sign-in account: to let a person sign in to the UI use `user create`.
    """
    settings = load_settings(config)

    async def go() -> None:
        async with _db(settings) as sessions, sessions() as session, session.begin():
            try:
                token = await auth.create_token(session, name=name, role=role, actor=_actor())
            except auth.AuthError as exc:
                raise _fail(str(exc)) from exc
        typer.echo(f"token for {name} ({role}) - shown once, store it safely:")
        typer.echo(token)

    _run(go)


@user_app.command("revoke")
def user_revoke(name: str, config: ConfigOpt = None) -> None:
    settings = load_settings(config)

    async def go() -> None:
        async with _db(settings) as sessions, sessions() as session, session.begin():
            try:
                await auth.revoke_token(session, name=name, actor=_actor())
            except auth.AuthError as exc:
                raise _fail(str(exc)) from exc
        typer.echo(f"{name}: revoked")

    _run(go)


PasswordStdinOpt = Annotated[
    bool,
    typer.Option(
        "--password-stdin",
        help="Read the password as one line from stdin (for provisioning scripts)",
    ),
]


def _read_password(from_stdin: bool) -> str:
    """Hidden prompt (asked twice) or one line from stdin; never a command-line value."""
    if from_stdin:
        line = sys.stdin.readline()
        if not line:
            raise _fail("--password-stdin: no password on stdin")
        return line.rstrip("\r\n")
    return str(typer.prompt("Password", hide_input=True, confirmation_prompt=True))


@user_app.command("create")
def user_create(
    name: str,
    role: Annotated[str, typer.Option("--role", help="viewer | analyst | lead | admin")],
    password_stdin: PasswordStdinOpt = False,
    config: ConfigOpt = None,
) -> None:
    """Create a local ACCOUNT for signing in to the UI (user name + password).

    The password is asked twice (hidden) or read from stdin with --password-stdin.
    For a script or automation use `user add` (API token) instead.
    """
    settings = load_settings(config)
    password = _read_password(password_stdin)

    async def go() -> None:
        async with _db(settings) as sessions, sessions() as session, session.begin():
            try:
                created = await accounts.create_account(
                    session, name=name, role=role, password=password, actor=_actor()
                )
            except auth.AuthError as exc:
                raise _fail(str(exc)) from exc
        typer.echo(f"account {created} ({role}) created")

    _run(go)


@user_app.command("passwd")
def user_passwd(
    name: str, password_stdin: PasswordStdinOpt = False, config: ConfigOpt = None
) -> None:
    """Set a new password for a local account (ends its sessions)."""
    settings = load_settings(config)
    password = _read_password(password_stdin)

    async def go() -> None:
        async with _db(settings) as sessions, sessions() as session, session.begin():
            try:
                await accounts.set_password(session, name=name, password=password, actor=_actor())
            except auth.AuthError as exc:
                raise _fail(str(exc)) from exc
        typer.echo(f"{name}: password changed, sessions ended")

    _run(go)


def _set_disabled(name: str, disabled: bool, config: Path | None) -> None:
    settings = load_settings(config)

    async def go() -> None:
        async with _db(settings) as sessions, sessions() as session, session.begin():
            try:
                await accounts.set_disabled(session, name=name, disabled=disabled, actor=_actor())
            except auth.AuthError as exc:
                raise _fail(str(exc)) from exc
        typer.echo(f"{name}: {'disabled, sessions ended' if disabled else 'enabled'}")

    _run(go)


@user_app.command("disable")
def user_disable(name: str, config: ConfigOpt = None) -> None:
    """Disable a local account and end its sessions."""
    _set_disabled(name, True, config)


@user_app.command("enable")
def user_enable(name: str, config: ConfigOpt = None) -> None:
    """Enable a disabled local account."""
    _set_disabled(name, False, config)


@user_app.command("role")
def user_role(
    name: str,
    role: Annotated[str, typer.Option("--role", help="viewer | analyst | lead | admin")],
    config: ConfigOpt = None,
) -> None:
    """Change the role of a local account (ends its sessions)."""
    settings = load_settings(config)

    async def go() -> None:
        async with _db(settings) as sessions, sessions() as session, session.begin():
            try:
                await accounts.set_role(session, name=name, role=role, actor=_actor())
            except auth.AuthError as exc:
                raise _fail(str(exc)) from exc
        typer.echo(f"{name}: role {role}, sessions ended")

    _run(go)


@user_app.command("list")
def user_list(config: ConfigOpt = None) -> None:
    """List local accounts and API tokens."""
    settings = load_settings(config)

    async def go() -> None:
        async with _db(settings) as sessions, sessions() as session:
            rows = await accounts.list_accounts(session)
            tokens = (
                (await session.execute(select(ApiTokenRow).order_by(ApiTokenRow.name)))
                .scalars()
                .all()
            )
        typer.echo("accounts (sign in to the UI):")
        for acc in rows:
            last = acc.last_login_at.isoformat(timespec="seconds") if acc.last_login_at else "never"
            state = "disabled" if acc.disabled else "enabled"
            typer.echo(f"  {acc.name:24} {acc.role:8} {state:9} last login: {last}")
        if not rows:
            typer.echo("  (none)")
        typer.echo("API tokens (scripts):")
        for tok in tokens:
            typer.echo(f"  {tok.name:24} {tok.role:8} {'revoked' if tok.revoked else 'active'}")
        if not tokens:
            typer.echo("  (none)")

    _run(go)


@app.command()
def serve(config: ConfigOpt = None) -> None:
    """Run the API and UI (binds to api.host, 127.0.0.1 by default; TLS when configured)."""
    import uvicorn

    settings = load_settings(config)
    if settings.api.auth == "none" and settings.api.host not in ("127.0.0.1", "localhost", "::1"):
        raise _fail("api.auth is 'none': refusing to listen on a non-loopback address")
    uvicorn.run(
        "ogar.api.app:app",
        host=settings.api.host,
        port=settings.api.port,
        ssl_certfile=str(settings.api.tls_cert) if settings.api.tls_cert else None,
        ssl_keyfile=str(settings.api.tls_key) if settings.api.tls_key else None,
    )


@app.command("mcp")
def mcp_serve(config: ConfigOpt = None) -> None:
    """Run the MCP server on stdio (tools: list_operations, create_mission, get_findings, coverage, run_query)."""
    from ogar.mcpserver.server import serve as serve_mcp

    serve_mcp(load_settings(config))


@report_app.command("docx")
def report_docx(
    markdown_file: Path,
    out: Annotated[Path | None, typer.Option("--out")] = None,
    config: ConfigOpt = None,
) -> None:
    """Convert a generated Markdown report to DOCX."""
    settings = load_settings(config)
    target = out or markdown_file.with_suffix(".docx")
    target.write_bytes(
        markdown_to_docx(
            markdown_file.read_text(encoding="utf-8"),
            classification=settings.classification.default,
        )
    )
    typer.echo(str(target))


@sensor_app.command("set")
def sensor_set(
    operation: OperationOpt,
    name: Annotated[
        str,
        typer.Option("--name", help="Sensor name (observer.name); * and ? match several"),
    ],
    direction: Annotated[str | None, typer.Option("--direction")] = None,
    tls: Annotated[str | None, typer.Option("--tls", help="metadata|decrypted|none")] = None,
    segment: Annotated[str | None, typer.Option("--segment")] = None,
    tap_mode: Annotated[str | None, typer.Option("--tap-mode")] = None,
    retention_meta_days: Annotated[int | None, typer.Option("--retention-meta-days")] = None,
    retention_pcap_days: Annotated[int | None, typer.Option("--retention-pcap-days")] = None,
    cluster: Annotated[
        str | None,
        typer.Option(
            "--cluster",
            help="Remote cluster alias, to tell same-named sensors apart; * and ? match several",
        ),
    ] = None,
    config: ConfigOpt = None,
) -> None:
    """State what a sensor can see. Until someone does, visibility is `unknown`.

    Wildcards describe many sensors at once (`--name '*' --cluster 'sonda1?'`); every changed
    sensor still gets its own audit row."""
    settings = load_settings(config)

    async def go() -> None:
        async with _db(settings) as sessions, sessions() as session, session.begin():
            op = await operations.get_operation(session, operation)
            nodes = [
                n
                for n in await graph_store.nodes(
                    session, graph=Graph.ENV, scope=str(op.id), kind="sensor"
                )
                if fnmatch.fnmatchcase(n.props["name"].lower(), name.lower())
                and (
                    cluster is None
                    or fnmatch.fnmatchcase((n.props.get("cluster") or "").lower(), cluster.lower())
                )
            ]
            if not nodes:
                raise _fail(f"no sensor matches {name!r}; run discovery first")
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


# ------------------------------------------------------------------ environment knowledge

EnvOpt = Annotated[
    str | None,
    typer.Option("--env", "-e", help="Environment name (default: environment from the config)"),
]


async def _knowledge[T](settings: Settings, fn: Callable[[KnowledgeService], Awaitable[T]]) -> T:
    async with _db(settings) as sessions:
        try:
            return await fn(KnowledgeService(sessions, settings.classification.default))
        except KnowledgeError as exc:
            raise _fail(str(exc)) from exc


def _fact_line(fact: Any) -> str:
    state = "REVOKED" if fact.revoked_at else fact.status
    until = f" until {fact.valid_until.date().isoformat()}" if fact.valid_until else ""
    expected = f' | expected: "{fact.expected_behaviour}"' if fact.expected_behaviour else ""
    return (
        f"{fact.ref}  {state:7} {fact.subject_kind:7} {fact.subject:30} {fact.role}{until}\n"
        f'          "{fact.statement}"{expected}\n'
        f"          {fact.author}, {fact.created_at.date().isoformat()}"
        + (f"; revoked by {fact.revoked_by}" if fact.revoked_at else "")
        + (f"; proposed by {fact.proposed_by}" if fact.proposed_by else "")
        + (f" ({fact.source_ref})" if fact.source_ref else "")
        + (f"; {fact.status} by {fact.decided_by}" if fact.decided_by else "")
        + (f': "{fact.decision_reason}"' if fact.decision_reason else "")
        + (f"; explains {', '.join(fact.explains_techniques)}" if fact.explains_techniques else "")
    )


@fact_app.command("add")
def fact_add(
    subject: Annotated[
        str, typer.Option("--subject", help="Host name, IP, CIDR, account, process or domain")
    ],
    role: Annotated[Role, typer.Option("--role", help="What the asset is")],
    note: Annotated[str, typer.Option("--note", help="What you know, in your own words")],
    expected: Annotated[
        str | None, typer.Option("--expected", help="Behaviour that is normal for it")
    ] = None,
    until: Annotated[
        str | None, typer.Option("--until", help="Valid until YYYY-MM-DD (end of that day, UTC)")
    ] = None,
    kind: Annotated[
        str | None,
        typer.Option(
            "--kind",
            help="host|ip|cidr|account|process|domain (default: auto-detect host/ip/cidr/account; "
            "give process or domain explicitly)",
        ),
    ] = None,
    explains: Annotated[
        list[str] | None,
        typer.Option(
            "--explains",
            help="ATT&CK technique id this fact explains, e.g. T1021.006 (repeatable); a finding "
            "whose every technique is covered is 'explained' on that host (ADR-023)",
        ),
    ] = None,
    env: EnvOpt = None,
    config: ConfigOpt = None,
) -> None:
    """Record what a human knows about an asset (e.g. 'host X is a vulnerability scanner')."""
    settings = load_settings(config)
    environment = env or settings.environment

    async def go(knowledge: KnowledgeService) -> None:
        fact = await knowledge.add_fact(
            environment,
            subject=subject,
            role=role.value,
            statement=note,
            actor=_actor(),
            kind=kind,
            expected=expected,
            valid_until=until,
            explains_techniques=explains,
        )
        typer.echo(f"fact {fact.ref} added to {environment!r}\n{_fact_line(fact)}")

    _run(lambda: _knowledge(settings, go))


@fact_app.command("list")
def fact_list(
    all_: Annotated[bool, typer.Option("--all", help="Include revoked facts")] = False,
    status: Annotated[
        str, typer.Option("--status", help="active (default) | proposed | rejected | all")
    ] = "active",
    env: EnvOpt = None,
    config: ConfigOpt = None,
) -> None:
    """List analyst facts of an environment (only active ones are context for agents)."""
    settings = load_settings(config)
    environment = env or settings.environment

    async def go(knowledge: KnowledgeService) -> None:
        facts = await knowledge.list_facts(environment, include_revoked=all_, status=status)
        if not facts:
            typer.echo(f"no facts in environment {environment!r}")
        for fact in facts:
            typer.echo(_fact_line(fact))

    _run(lambda: _knowledge(settings, go))


@fact_app.command("revoke")
def fact_revoke(fact_id: str, env: EnvOpt = None, config: ConfigOpt = None) -> None:
    """Revoke a fact (it stays in the database, with who revoked it and when)."""
    settings = load_settings(config)
    environment = env or settings.environment

    async def go(knowledge: KnowledgeService) -> None:
        fact = await knowledge.revoke_fact(environment, fact_id, _actor())
        typer.echo(f"fact {fact.ref} revoked")

    _run(lambda: _knowledge(settings, go))


@fact_app.command("accept")
def fact_accept(fact_id: str, env: EnvOpt = None, config: ConfigOpt = None) -> None:
    """Accept a proposed fact: it becomes active context, with you as its author."""
    settings = load_settings(config)
    environment = env or settings.environment

    async def go(knowledge: KnowledgeService) -> None:
        fact = await knowledge.accept_fact(environment, fact_id, _actor())
        typer.echo(f"fact {fact.ref} accepted\n{_fact_line(fact)}")

    _run(lambda: _knowledge(settings, go))


@fact_app.command("reject")
def fact_reject(
    fact_id: str,
    reason: Annotated[str, typer.Option("--reason", help="Why the proposal is declined")],
    env: EnvOpt = None,
    config: ConfigOpt = None,
) -> None:
    """Reject a proposed fact (it stays in the database, with who decided and why)."""
    settings = load_settings(config)
    environment = env or settings.environment

    async def go(knowledge: KnowledgeService) -> None:
        fact = await knowledge.reject_fact(environment, fact_id, _actor(), reason)
        typer.echo(f"fact {fact.ref} rejected")

    _run(lambda: _knowledge(settings, go))


@asset_app.command("list")
def asset_list(
    kind: Annotated[AssetKind | None, typer.Option("--kind")] = None,
    contains: Annotated[str | None, typer.Option("--contains", help="Substring of name/IP")] = None,
    env: EnvOpt = None,
    config: ConfigOpt = None,
) -> None:
    """List assets of an environment (from discovery, import or by hand)."""
    settings = load_settings(config)
    environment = env or settings.environment

    async def go(knowledge: KnowledgeService) -> None:
        assets = await knowledge.list_assets(
            environment, kind=kind.value if kind else None, contains=contains
        )
        if not assets:
            typer.echo(f"no assets in environment {environment!r} (run `ogar discover`)")
        for a in assets:
            seen = ",".join(sorted({str(s.get("dataset", s.get("source", ""))) for s in a.seen_in}))
            typer.echo(
                f"{a.kind:8} {a.key:36} last seen {a.last_seen.date().isoformat()}  "
                f"[{a.origin}] {seen}"
            )

    _run(lambda: _knowledge(settings, go))


@asset_app.command("show")
def asset_show(ref: str, env: EnvOpt = None, config: ConfigOpt = None) -> None:
    """An asset (by name or IP) with the facts that apply to it."""
    settings = load_settings(config)
    environment = env or settings.environment

    async def go(knowledge: KnowledgeService) -> None:
        asset = await knowledge.get_asset(environment, ref)
        facts = await knowledge.facts_for(environment, [ref, *(asset.names if asset else [])])
        facts += [
            m
            for m in await knowledge.facts_for(environment, asset.ips if asset else [])
            if m.fact_id not in {f.fact_id for f in facts}
        ]
        if asset is None and not facts:
            raise _fail(f"nothing known about {ref!r} in environment {environment!r}")
        if asset is not None:
            _echo_json(asset.model_dump())
        else:
            typer.echo(f"no asset row for {ref!r} (facts only)")
        for m in facts:
            typer.echo(
                f"fact {m.fact_id}: {m.subject} ({m.subject_kind}) = {m.role} - "
                f'"{m.statement}" ({m.author}, {m.created_at.date().isoformat()})'
            )

    _run(lambda: _knowledge(settings, go))


@asset_app.command("import")
def asset_import(csv_path: Path, env: EnvOpt = None, config: ConfigOpt = None) -> None:
    """Import facts from CSV (columns subject,role,note[,expected,until]); bad rows are reported."""
    settings = load_settings(config)
    environment = env or settings.environment

    async def go(knowledge: KnowledgeService) -> None:
        try:
            report = await import_facts_csv(knowledge, environment, csv_path, _actor())
        except OSError as exc:
            raise _fail(str(exc)) from exc
        for line, message in report.errors:
            typer.secho(f"line {line}: {message}", fg=typer.colors.RED, err=True)
        typer.echo(f"imported {report.imported} fact(s), rejected {len(report.errors)} row(s)")
        if report.errors:
            raise typer.Exit(code=1)

    _run(lambda: _knowledge(settings, go))


@knowledge_app.command("propose-recurring")
def knowledge_propose_recurring(operation: OperationOpt, config: ConfigOpt = None) -> None:
    """Propose facts for (entity, technique set) pairs that keep coming back in supported
    findings (ADR-023). Deterministic; proposals are inert until a human accepts them."""
    settings = load_settings(config)

    async def go() -> None:
        async with _db(settings) as sessions:
            async with sessions() as session:
                op = await operations.get_operation(session, operation)
            knowledge = KnowledgeService(sessions, settings.classification.default)
            reviews = ReviewService(sessions, knowledge, settings.classification.default)
            result = await propose_recurring(
                sessions,
                knowledge,
                reviews,
                op,
                min_findings=settings.knowledge.recurrence_min_findings,
                min_days=settings.knowledge.recurrence_min_days,
            )
        typer.echo(
            f"{result.candidates} recurring pair(s); proposed {len(result.proposed)}, "
            f"skipped {len(result.skipped)}"
        )
        for fact in result.proposed:
            typer.echo(_fact_line(fact))
        for skipped in result.skipped:
            typer.echo(
                f"  skipped {skipped.subject_kind} {skipped.subject} "
                f"({', '.join(skipped.techniques)}): {skipped.reason}"
            )

    _run(go)


# ------------------------------------------------------------------ finding review (ADR-016)


async def _reviews[T](settings: Settings, fn: Callable[[ReviewService], Awaitable[T]]) -> T:
    async with _db(settings) as sessions:
        knowledge = KnowledgeService(sessions, settings.classification.default)
        try:
            return await fn(ReviewService(sessions, knowledge, settings.classification.default))
        except (ReviewError, KnowledgeError) as exc:
            raise _fail(str(exc)) from exc


def _draft_line(index: int, draft: FactDraft) -> str:
    return f"  [{index}] {draft.subject_kind.value:7} {draft.subject}"


def _review_label(review: ReviewView | None) -> str:
    if review is None:
        return "-"
    return f"{review.verdict} ({review.reviewer}, {review.created_at.date().isoformat()})"


@finding_app.command("list")
def finding_list(operation: OperationOpt, config: ConfigOpt = None) -> None:
    """Findings of an operation with the latest analyst review of each identity."""
    settings = load_settings(config)

    async def go() -> None:
        async with _db(settings) as sessions:
            async with sessions() as session:
                op = await operations.get_operation(session, operation)
                rows = (
                    (
                        await session.execute(
                            select(GraphNodeRow)
                            .where(
                                GraphNodeRow.graph == Graph.HUNT.value,
                                GraphNodeRow.kind == "finding",
                                GraphNodeRow.mission_id.in_(
                                    select(MissionRow.id).where(MissionRow.operation_id == op.id)
                                ),
                            )
                            .order_by(GraphNodeRow.created_at)
                        )
                    )
                    .scalars()
                    .all()
                )
            knowledge = KnowledgeService(sessions, settings.classification.default)
            reviews = await ReviewService(sessions, knowledge).reviews_for(
                op.environment, [finding_match_key(r.props) for r in rows]
            )
        if not rows:
            typer.echo("no findings")
        for row in rows:
            review = reviews.get(finding_match_key(row.props))
            typer.echo(
                f"{short(row.id)}  {row.props['severity']:8} {row.props['title']}\n"
                f"          review: {_review_label(review)}"
                + (f' - "{review.reason}"' if review else "")
            )

    _run(go)


@finding_app.command("drafts")
def finding_drafts(
    finding: str,
    operation: OperationOpt,
    reason: Annotated[str, typer.Option("--reason", help="The reason (becomes the statement)")],
    config: ConfigOpt = None,
) -> None:
    """Fact drafts offered for a finding (one per entity that parses as a subject). Read-only."""
    settings = load_settings(config)

    async def go(reviews: ReviewService) -> None:
        async with _db(settings) as sessions, sessions() as session:
            op = await operations.get_operation(session, operation)
        drafts = await reviews.drafts_for(op, finding, reason)
        if not drafts:
            typer.echo("no entity of this finding parses as a fact subject")
        for i, draft in enumerate(drafts):
            typer.echo(_draft_line(i, draft))

    _run(lambda: _reviews(settings, go))


@finding_app.command("review")
def finding_review(
    finding: str,
    operation: OperationOpt,
    verdict: Annotated[str, typer.Option("--verdict", help=" | ".join(VERDICTS))],
    reason: Annotated[str, typer.Option("--reason", help="Why (required, max 500 characters)")],
    fact: Annotated[
        list[int] | None,
        typer.Option(
            "--fact",
            help="Propose the fact draft with this index (see `finding drafts`); repeatable",
        ),
    ] = None,
    config: ConfigOpt = None,
) -> None:
    """Review a finding: confirmed, false_positive or benign (expected here), with a reason.

    The review annotates the finding's identity in this environment, also for later missions;
    it hides nothing. Fact proposals are created only for the --fact indexes you give.
    """
    settings = load_settings(config)

    async def go(reviews: ReviewService) -> None:
        async with _db(settings) as sessions, sessions() as session:
            op = await operations.get_operation(session, operation)
        offered = await reviews.drafts_for(op, finding, reason)
        chosen: list[FactDraft] = []
        for index in fact or []:
            if not 0 <= index < len(offered):
                raise _fail(f"no fact draft {index}; {len(offered)} offered")
            chosen.append(offered[index])
        result = await reviews.review_finding(
            op, finding, verdict=verdict, reason=reason, actor=_actor(), propose_facts=chosen
        )
        typer.echo(f"{result.review.verdict}: {result.review.finding_title}")
        for proposed in result.proposed_facts:
            typer.echo(f"proposed fact {proposed.ref}: {proposed.subject_kind} {proposed.subject}")
        if verdict != "confirmed" and not chosen and offered:
            typer.echo("fact drafts offered (none created; repeat with --fact N to propose):")
            for i, draft in enumerate(offered):
                typer.echo(_draft_line(i, draft))

    _run(lambda: _reviews(settings, go))


playbook_app = typer.Typer(no_args_is_help=True, help="Hunt playbooks (knowledge for workers)")
app.add_typer(playbook_app, name="playbook")


@playbook_app.command("list")
def playbook_list(config: ConfigOpt = None) -> None:
    """List bundled and user playbooks."""
    from ogar.playbooks import load_playbooks

    settings = load_settings(config)
    loaded = load_playbooks(settings.playbooks.path)
    for pb in loaded.playbooks:
        typer.echo(
            f"{pb.name}\t{','.join(pb.techniques)}\t{','.join(pb.datasets)}\t"
            f"{pb.profile}\t{pb.origin}"
        )
    for message in loaded.errors:
        typer.secho(f"rejected: {message}", fg=typer.colors.RED, err=True)
    if not settings.playbooks.enabled:
        typer.echo("note: playbooks.enabled is false; workers are not given any playbook")


@playbook_app.command("show")
def playbook_show(name: str, config: ConfigOpt = None) -> None:
    """Show one playbook."""
    from ogar.playbooks import load_playbooks

    loaded = load_playbooks(load_settings(config).playbooks.path)
    pb = next((p for p in loaded.playbooks if p.name == name), None)
    if pb is None:
        raise _fail(f"no playbook named {name!r}; see `ogar playbook list`")
    typer.echo(f"name: {pb.name} ({pb.origin}, {pb.path})")
    typer.echo(f"description: {pb.description}")
    typer.echo(f"techniques: {', '.join(pb.techniques)}")
    typer.echo(f"datasets: {', '.join(pb.datasets)}")
    typer.echo(f"profile: {pb.profile}")
    typer.echo("")
    typer.echo(pb.body)


@playbook_app.command("check")
def playbook_check(
    path: Annotated[
        Path | None,
        typer.Argument(help="Directory of playbooks; default: bundled + playbooks.path"),
    ] = None,
    config: ConfigOpt = None,
) -> None:
    """Validate playbooks: format, limits, query blocks and technique ids (needs the threat
    graph in the database; without it only that check is skipped). Exit code 1 if any is invalid."""
    from ogar.graphs.kinds import GLOBAL_SCOPE, Graph
    from ogar.playbooks.loader import LIBRARY, load_directory

    settings = load_settings(config)
    if path is not None:
        found, errors = load_directory(path, "user")
    else:
        found, errors = load_directory(LIBRARY, "bundled")
        if settings.playbooks.path is not None:
            user, user_errors = load_directory(settings.playbooks.path, "user")
            found, errors = found + user, errors + user_errors

    async def technique_problems() -> list[str]:
        problems = []
        async with _db(settings) as sessions, sessions() as session:
            loaded = (
                await session.execute(
                    select(GraphNodeRow.id)
                    .where(
                        GraphNodeRow.graph == Graph.THREAT.value,
                        GraphNodeRow.scope == GLOBAL_SCOPE,
                        GraphNodeRow.kind == "technique",
                    )
                    .limit(1)
                )
            ).first()
            if loaded is None:
                raise LookupError("the threat graph is empty (run `ogar attack load`)")
            for pb in found:
                for tid in pb.techniques:
                    status = await stix_loader.validate_technique_id(session, tid)
                    if status is not stix_loader.TechniqueStatus.VALID:
                        problems.append(f"{pb.path}: technique {tid} is {status.value}")
        return problems

    try:
        errors += _run(technique_problems)
    except Exception as exc:  # no database / no bundle: skip only this check
        typer.secho(f"technique ids not checked: {exc}", fg=typer.colors.YELLOW, err=True)
    for message in errors:
        typer.secho(f"INVALID {message}", fg=typer.colors.RED, err=True)
    typer.echo(f"{len(found)} playbook(s) parsed, {len(errors)} problem(s)")
    if errors:
        raise typer.Exit(code=1)


if __name__ == "__main__":
    app()
