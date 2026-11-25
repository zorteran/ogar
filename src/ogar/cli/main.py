"""``ogar`` command line. Thin: parse arguments, call services, print."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any

import typer
from sqlalchemy import select

from ogar.attack import stix_loader
from ogar.backends.base import BackendError, QueryLanguage, SiemBackend
from ogar.backends.registry import create_siem_backend
from ogar.config import Settings, load_settings
from ogar.db import migrate
from ogar.db.models import QueryLedgerRow
from ogar.db.session import SessionFactory, make_engine, make_session_factory
from ogar.discovery.job import run_discovery
from ogar.domain.models import Actor, QueryContext, Scope, TimeRange
from ogar.evidence.store import FilesystemEvidenceStore
from ogar.graphs import store as graph_store
from ogar.graphs.kinds import Graph
from ogar.services import operations
from ogar.services.query import QueryService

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
app.add_typer(db_app, name="db")
app.add_typer(op_app, name="operation")
app.add_typer(attack_app, name="attack")
app.add_typer(ledger_app, name="ledger")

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
    config: ConfigOpt = None,
) -> None:
    """Create an operation with its scope."""
    settings = load_settings(config)

    async def go() -> None:
        scope = Scope(
            index_patterns=index_pattern, time_from=_parse_ts(time_from), time_to=_parse_ts(time_to)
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


if __name__ == "__main__":
    app()
