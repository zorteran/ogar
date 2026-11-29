"""Adversary emulation, lab only: request -> human approval -> run on an allow-listed host ->
verify whether the detection fired.

The allowlist (``emulation.hosts``) is checked when the action is requested *and* again when
it executes. There is no code path that runs a test on anything else.
"""

from __future__ import annotations

import asyncio
import base64
import json
import re
import shlex
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from ogar.agents.deps import Deps
from ogar.audit import log as audit
from ogar.backends.base import QueryLanguage
from ogar.config import EmulationHost, Settings
from ogar.db.models import ActionRequestRow
from ogar.detection.publish import PublishError, find_candidate
from ogar.domain.models import Actor, Operation, QueryContext, TimeRange
from ogar.emulation.atomics import AtomicTest, find_test, load_tests
from ogar.graphs import store
from ogar.graphs.kinds import EmulationResult, Graph
from ogar.hunt.service import short
from ogar.services.query import SourceError

EMULATION_RUN = "emulation.run"
_FIELD = re.compile(r"[A-Za-z_@][A-Za-z0-9_.@]*")
VERIFIER = Actor(type="system", id="emulation-verify")
_SHELLS = {
    "sh": ["sh", "-c"],
    "bash": ["bash", "-c"],
    "command_prompt": ["cmd", "/c"],
    "powershell": ["powershell", "-Command"],
}


class EmulationError(Exception):
    """``code`` is machine-readable (the API returns it next to the text): ``host_not_allowed``,
    ``platform_mismatch``, ``elevation_required``, ``candidate_not_found``, ``test_not_found``,
    ``argument_invalid`` or the default ``emulation_invalid``."""

    def __init__(self, message: str, code: str = "emulation_invalid") -> None:
        super().__init__(message)
        self.code = code


def allowed_host(settings: Settings, name: str) -> EmulationHost:
    host = next((h for h in settings.emulation.hosts if h.name == name), None)
    if host is None:
        allowed = ", ".join(h.name for h in settings.emulation.hosts) or "none"
        raise EmulationError(
            f"host {name!r} is not on the emulation allowlist (allowed: {allowed})",
            "host_not_allowed",
        )
    return host


def _argv(settings: Settings, host: EmulationHost, executor: str, command: str) -> list[str]:
    shell = _SHELLS.get(executor)
    if shell is None:
        raise EmulationError(f"executor {executor!r} is not supported")
    if host.runner == "docker":
        return ["docker", "exec", host.target, *shell, command]
    if host.platform == "windows":
        # Windows' default SSH shell is cmd.exe, where POSIX quoting means nothing. The whole
        # test travels as one base64 argument, so no quoting rule can alter it on the way.
        script = command if executor == "powershell" else _cmd_through_powershell(command)
        encoded = base64.b64encode(script.encode("utf-16-le")).decode()
        remote = f"powershell -NoProfile -NonInteractive -EncodedCommand {encoded}"
        return ["ssh", *settings.emulation.ssh_options, host.target, remote]
    remote = " ".join(shlex.quote(part) for part in [*shell, command])
    return ["ssh", *settings.emulation.ssh_options, host.target, remote]


def _cmd_through_powershell(command: str) -> str:
    """A ``command_prompt`` test for a Windows host: written to a temporary .cmd file and run by
    cmd.exe, so multi-line tests and cmd quoting behave as their author meant."""
    if "\n'@" in command:
        raise EmulationError("the test contains a PowerShell here-string terminator")
    return (
        "$f = Join-Path $env:TEMP ('ogar-' + [guid]::NewGuid().ToString('N') + '.cmd'); "
        "Set-Content -Path $f -Encoding ascii -Value @'\n@echo off\n"
        + command
        + "\n'@\n& cmd.exe /c $f; $code = $LASTEXITCODE; Remove-Item -Force $f; exit $code"
    )


async def _run(argv: list[str], timeout_s: int) -> dict[str, Any]:
    proc = await asyncio.create_subprocess_exec(
        *argv, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT
    )
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout_s)
    except TimeoutError:
        proc.kill()
        return {"exit_code": None, "output": "timed out"}
    return {"exit_code": proc.returncode, "output": out.decode(errors="replace")[-2000:]}


async def execute(
    settings: Settings, operation: Operation, params: dict[str, Any]
) -> dict[str, Any]:
    """Actuator executor for ``emulation.run``."""
    host = allowed_host(settings, str(params["host"]))  # checked again at execution time
    started = datetime.now(UTC)
    timeout = settings.emulation.command_timeout_s
    result: dict[str, Any] = {"host": host.name, "started_at": started.isoformat()}
    result["test"] = await _run(
        _argv(settings, host, params["executor"], params["command"]), timeout
    )
    if params.get("cleanup"):
        result["cleanup"] = await _run(
            _argv(settings, host, params["executor"], params["cleanup"]), timeout
        )
    if settings.emulation.post_command:
        result["post"] = await _run(list(settings.emulation.post_command), timeout * 3)
    result["finished_at"] = datetime.now(UTC).isoformat()
    return result


def _check_elevation(settings: Settings, test: AtomicTest) -> None:
    if test.elevation_required and not settings.emulation.allow_elevation:
        raise EmulationError(
            "the test needs elevation; OGAR runs such tests only where emulation.allow_elevation "
            "is set (a lab whose emulation account is an administrator on purpose)",
            "elevation_required",
        )


PREREQ_FLAG = " - HAS PREREQUISITES NOT RUN BY OGAR"
FETCH_FLAG = " - DOWNLOADS FROM THE INTERNET"


def _prerequisites(test: AtomicTest, arguments: dict[str, str] | None) -> dict[str, Any]:
    """Params entry listing the test's prerequisites (empty dict when it has none)."""
    if not test.has_prerequisites:
        return {}
    return {"prerequisites": test.render_prerequisites(arguments)}


async def request_scenario(
    deps: Deps,
    operation: Operation,
    *,
    test_ref: str,
    host_name: str,
    arguments: dict[str, str] | None = None,
    note: str = "",
    keep_artifacts: bool = False,
    actor: Actor,
) -> ActionRequestRow:
    """Queue one emulation test that is not tied to a detection candidate: ground truth for
    hunts ("this technique ran on this host at this time"). Same allowlist, same approval gate
    and the same executor as a candidate's test.

    ``keep_artifacts`` skips the test's cleanup command, for steps of a chain whose effect must
    outlive the request (a scheduled task that fires later). The request says so, so the
    approver sees that something stays on the lab host."""
    assert deps.actuator is not None
    host = allowed_host(deps.settings, host_name)
    try:
        test = find_test(load_tests(deps.settings.emulation.atomics_path), test_ref)
        command, cleanup = test.render(arguments)
    except LookupError as exc:
        raise EmulationError(str(exc), "test_not_found") from exc
    except ValueError as exc:
        raise EmulationError(str(exc), "argument_invalid") from exc
    if host.platform not in test.platforms:
        raise EmulationError(
            f"test supports {test.platforms}, host {host.name} is {host.platform}",
            "platform_mismatch",
        )
    _check_elevation(deps.settings, test)
    return await deps.actuator.request(
        operation,
        kind=EMULATION_RUN,
        summary=f"Scenario: {test.technique_id} '{test.name}' on lab host {host.name}"
        + (" - NO CLEANUP, artifacts stay on the host" if keep_artifacts and cleanup else "")
        + (PREREQ_FLAG if test.has_prerequisites else "")
        + (FETCH_FLAG if test.fetches_remote else "")
        + (f" ({note.strip()[:120]})" if note.strip() else ""),
        params={
            "host": host.name,
            "executor": test.executor,
            "command": command,
            "cleanup": None if keep_artifacts else cleanup,
            "skipped_cleanup": cleanup if keep_artifacts else None,
            "test_name": test.name,
            "test_guid": test.guid,
            "technique_id": test.technique_id,
            "scenario": True,
            "fetches_remote": test.fetches_remote,
            **_prerequisites(test, arguments),
        },
        actor=actor,
    )


async def request_emulation(
    deps: Deps,
    operation: Operation,
    mission_id: uuid.UUID,
    candidate_ref: str,
    *,
    test_ref: str,
    host_name: str,
    arguments: dict[str, str] | None = None,
    actor: Actor,
) -> ActionRequestRow:
    """Queue one emulation test for a detection candidate. Runs only after approval."""
    assert deps.actuator is not None
    host = allowed_host(deps.settings, host_name)
    try:
        candidate = await find_candidate(deps, mission_id, candidate_ref)
        test = find_test(load_tests(deps.settings.emulation.atomics_path), test_ref)
        command, cleanup = test.render(arguments)
    except PublishError as exc:
        raise EmulationError(str(exc), exc.code) from exc
    except LookupError as exc:
        raise EmulationError(str(exc), "test_not_found") from exc
    except ValueError as exc:
        raise EmulationError(str(exc), "argument_invalid") from exc
    if host.platform not in test.platforms:
        raise EmulationError(
            f"test supports {test.platforms}, host {host.name} is {host.platform}",
            "platform_mismatch",
        )
    _check_elevation(deps.settings, test)
    return await deps.actuator.request(
        operation,
        kind=EMULATION_RUN,
        summary=f"Emulate {test.technique_id} '{test.name}' on lab host {host.name} "
        f"to validate detection '{candidate.props['title']}'"
        + (PREREQ_FLAG if test.has_prerequisites else "")
        + (FETCH_FLAG if test.fetches_remote else ""),
        params={
            "host": host.name,
            "executor": test.executor,
            "command": command,
            "cleanup": cleanup,
            "test_name": test.name,
            "test_guid": test.guid,
            "technique_id": test.technique_id,
            "candidate": str(candidate.id),
            "mission": str(mission_id),
            "fetches_remote": test.fetches_remote,
            **_prerequisites(test, arguments),
        },
        actor=actor,
        mission_id=mission_id,
    )


def verification_query(rule: dict[str, Any], targets: list[str]) -> tuple[QueryLanguage, str]:
    """The query that replays a stored Kibana rule over the test window.

    ES|QL and EQL rules run as they are. A threshold rule (KQL written by the program) is
    replayed in ES|QL: the rule's KQL as the filter, counted per threshold field, with the
    rule's own threshold and cardinality applied - so "detected" means the rule's condition
    was met, not merely that matching events exist. Raises :class:`EmulationError` for a rule
    this instance cannot replay."""
    language = str(rule.get("language", ""))
    if language in (QueryLanguage.ESQL.value, QueryLanguage.EQL.value):
        return QueryLanguage(language), str(rule["query"])
    if rule.get("type") == "threshold" and language == "kuery":
        threshold = rule.get("threshold") or {}
        fields = [str(f) for f in threshold.get("field") or []]
        cardinality = threshold.get("cardinality") or []
        names = [*fields, *(str(c["field"]) for c in cardinality)]
        if any(not _FIELD.fullmatch(n) for n in names):
            raise EmulationError("the threshold rule names a field that cannot be replayed")
        kql = str(rule["query"]).replace("\\", "\\\\").replace('"', '\\"')
        stats = ["hits = COUNT(*)", "hosts = VALUES(host.name)"]
        having = [f"hits >= {int(threshold.get('value', 1))}"]
        for i, c in enumerate(cardinality):
            stats.append(f"distinct_{i} = COUNT_DISTINCT({c['field']})")
            having.append(f"distinct_{i} >= {int(c['value'])}")
        by = f" BY {', '.join(fields)}" if fields else ""
        return QueryLanguage.ESQL, (
            f'FROM {", ".join(targets)} | WHERE KQL("{kql}") '
            f"| STATS {', '.join(stats)}{by} | WHERE {' AND '.join(having)}"
        )
    raise EmulationError(
        f"a {rule.get('type', '?')} rule in {language or '?'} cannot be replayed for verification"
    )


async def verify(
    deps: Deps,
    operation: Operation,
    action: ActionRequestRow,
    *,
    grace_s: int = 60,
    actor: Actor | None = None,
) -> EmulationResult:
    """Did the detection see the emulated behaviour? Runs the rule query through the guard over
    the test window and counts hits that involve the test host. Deterministic."""
    params = action.params
    mission_id = uuid.UUID(params["mission"])
    candidate = await find_candidate(deps, mission_id, params["candidate"][:8])
    base = {
        "uid": uuid.uuid4().hex,
        "candidate_id": str(candidate.id),
        "action_id": str(action.id),
        "test_name": params["test_name"],
        "technique_id": params.get("technique_id"),
        "host": params["host"],
    }
    if action.status != "executed" or not action.result:
        result = EmulationResult(
            **base,
            started_at="",
            finished_at="",
            verdict="not_run",
            note=f"action is {action.status}",
        )
    else:
        started = datetime.fromisoformat(action.result["started_at"]) - timedelta(seconds=30)
        finished = datetime.fromisoformat(action.result["finished_at"]) + timedelta(seconds=grace_s)
        scope = operation.scope
        window = TimeRange(start=max(started, scope.time_from), end=min(finished, scope.time_to))
        host = allowed_host(deps.settings, params["host"])
        rule_blob = candidate.props["artifact_refs"].get("kibana_rule.json")
        note = None
        not_run = False
        hits = 0
        ledger_id = None
        if rule_blob is None:
            note = "only Elastic rules can be verified against the SIEM (Suricata: check sensor alerts)"
        else:
            rule = json.loads(deps.query.load_blob(rule_blob))
            # the rule is checked where it was written for: its source and that source's scope
            source = candidate.props.get("source") or deps.query.primary_of(operation)
            try:
                if source not in deps.query.sources_for(operation):
                    raise SourceError(
                        f"source {source!r} of the detection is not in the operation scope"
                    )
                targets = deps.query.targets_for(operation, source)
                language, text = verification_query(rule, targets)
            except (SourceError, EmulationError) as exc:
                note = f"verification not run: {exc}"
                not_run = True
            else:
                outcome = await deps.query.run(
                    QueryContext(operation=operation, actor=VERIFIER, mission_id=mission_id),
                    language=language,
                    text=text,
                    time_range=window,
                    target=",".join(targets) if language is QueryLanguage.EQL else None,
                    analytic=True,
                    source=source,
                )
                ledger_id = short(outcome.ledger_id)
                if not outcome.ok or outcome.evidence_ref is None:
                    # a query that could not run says nothing about the detection
                    note = f"verification not run: query rejected: {outcome.reason}"
                    not_run = True
                else:
                    _, rows = deps.query.load_rows(outcome.evidence_ref)
                    needles = [e.lower() for e in host.entities] or [host.name.lower()]
                    hits = sum(
                        1
                        for row in rows
                        if any(n in " ".join(str(c).lower() for c in row) for n in needles)
                    )
        result = EmulationResult(
            **base,
            started_at=window.start.isoformat(),
            finished_at=window.end.isoformat(),
            verdict="not_run" if not_run else ("detected" if hits else "missed"),
            hits=hits,
            ledger_id=ledger_id,
            note=note,
        )
    async with deps.sessions() as session, session.begin():
        node_id = await store.upsert_node(
            session,
            graph=Graph.HUNT,
            scope=str(mission_id),
            kind="emulation_result",
            props=result,
            classification=operation.classification,
            actor=VERIFIER,
            mission_id=mission_id,
        )
        await store.upsert_edges(session, [(node_id, candidate.id, "tests")], actor=VERIFIER)
        if actor is not None:  # a person asked for the check: it is an action of theirs
            audit.record(
                session,
                actor=actor,
                action="emulation.verified",
                outcome=result.verdict,
                object_ref=f"action_request:{action.id}",
                operation_id=operation.id,
                detail={"candidate": str(candidate.id), "hits": result.hits},
            )
    return result
