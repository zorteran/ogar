"""Operation-level reporting: daily SITREP, final report, handover package and AAR.

Bodies are assembled from the graphs, ledger and action log; the LLM writes only the opening
summary paragraph from the same facts (and the report says so when it could not).
"""

from __future__ import annotations

import io
import json
import zipfile
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select

from ogar.agents import prompts
from ogar.agents.deps import Deps
from ogar.agents.loop import run_agent
from ogar.audit import log as audit
from ogar.coverage import engine as coverage
from ogar.db.models import ActionRequestRow, GraphNodeRow, MissionRow, QueryLedgerRow, as_utc
from ogar.dco import incidents as dco_incidents
from ogar.dco import phases
from ogar.domain.models import Actor, Operation
from ogar.graphs import store
from ogar.graphs.kinds import Graph
from ogar.hunt.service import short
from ogar.knowledge.incidents import IncidentGroup
from ogar.llm.client import LLMError

REPORTER = Actor(type="agent", id="reporter")
NO_SUMMARY = {
    "pl": "(podsumowanie LLM niedostępne — poniżej fakty)",
    "en": "(LLM summary unavailable - facts follow)",
}
STATUS_PL = {"supported": "potwierdzona", "refuted": "odrzucona", "inconclusive": "nierozstrzygnięta",
             "open": "otwarta", "testing": "w toku"}  # fmt: skip
#: hunt result of a technique in the coverage table (an analyst-rated finding = "potwierdzona")
RESULT_PL = {"confirmed": "potwierdzona (finding oceniony)", "supported_unreviewed": "do oceny",
             "supported_dismissed": "odrzucone przez analityka", "refuted": "odrzucona",
             "inconclusive": "nierozstrzygnięta", "testing": "w toku", "none": "brak"}  # fmt: skip


class OperationFacts:
    def __init__(self) -> None:
        self.missions: list[MissionRow] = []
        self.nodes: dict[str, list[GraphNodeRow]] = {}
        self.ledger_total = 0
        self.ledger_rejected = 0
        self.actions: list[ActionRequestRow] = []
        self.checklist: list[phases.Item] = []
        self.coverage: list[coverage.CoverageRow] = []
        self.sensors: list[dict[str, Any]] = []
        self.terrain: list[dict[str, Any]] = []
        #: incidents with a finding of this operation (read-time grouping across missions)
        self.incidents: list[IncidentGroup] = []
        #: this operation's findings that have no technique (never grouped): id -> title, severity
        self.ungrouped: list[Any] = []

    def of(self, kind: str, since: datetime | None = None) -> list[GraphNodeRow]:
        rows = self.nodes.get(kind, [])
        return [r for r in rows if since is None or as_utc(r.created_at) >= since]

    def title(self, mission_id: Any) -> str:
        return next((m.title for m in self.missions if m.id == mission_id), "?")


async def gather(deps: Deps, operation: Operation) -> OperationFacts:
    facts = OperationFacts()
    async with deps.sessions() as session:
        facts.missions = list(
            (
                await session.execute(
                    select(MissionRow)
                    .where(MissionRow.operation_id == operation.id)
                    .order_by(MissionRow.created_at)
                )
            ).scalars()
        )
        ids = [m.id for m in facts.missions]
        if ids:
            rows = (
                (
                    await session.execute(
                        select(GraphNodeRow)
                        .where(
                            GraphNodeRow.graph == Graph.HUNT.value, GraphNodeRow.mission_id.in_(ids)
                        )
                        .order_by(GraphNodeRow.created_at)
                    )
                )
                .scalars()
                .all()
            )
            for row in rows:
                facts.nodes.setdefault(row.kind, []).append(row)
        facts.ledger_total = int(
            await session.scalar(
                select(func.count())
                .select_from(QueryLedgerRow)
                .where(QueryLedgerRow.operation_id == operation.id)
            )
            or 0
        )
        facts.ledger_rejected = int(
            await session.scalar(
                select(func.count())
                .select_from(QueryLedgerRow)
                .where(
                    QueryLedgerRow.operation_id == operation.id,
                    QueryLedgerRow.status.like("rejected%"),
                )
            )
            or 0
        )
        facts.actions = list(
            (
                await session.execute(
                    select(ActionRequestRow).where(ActionRequestRow.operation_id == operation.id)
                )
            ).scalars()
        )
        facts.checklist = await phases.checklist(session, operation)
        facts.coverage = await coverage.compute(
            session, operation, only_focus=True, reviews=deps.reviews
        )
        facts.sensors = [
            n.props
            for n in await store.nodes(
                session, graph=Graph.ENV, scope=str(operation.id), kind="sensor"
            )
        ]
        facts.terrain = [
            n.props
            for n in await store.nodes(
                session, graph=Graph.ENV, scope=str(operation.id), kind="key_terrain"
            )
        ]
    env = await dco_incidents.load_environment_incidents(deps, operation)
    facts.incidents = env.for_operation(operation.id)
    facts.ungrouped = [m for m in env.ungrouped if m.operation_id == str(operation.id)]
    return facts


async def _summary(deps: Deps, operation: Operation, facts_text: str) -> str:
    no_thinking = {"reasoning_effort": "none", "chat_template_kwargs": {"enable_thinking": False}}
    for params in (deps.settings.llm.params_for("reporter"), no_thinking):
        try:
            result = await run_agent(
                deps.llm,
                model=deps.settings.llm.model_for("reporter"),
                system=prompts.load("sitrep") + deps.language_directive(),
                user=facts_text,
                tools=[],
                max_steps=1,
                llm_params=params,
                recorder=deps.recorder(role="reporter", mission_id=None, operation_id=operation.id),
            )
        except LLMError:
            break
        if result.final_text.strip():
            return result.final_text.strip()
    return NO_SUMMARY[deps.settings.language]


_SEVERITY_PL = {"info": "INFO", "low": "NISKI", "medium": "ŚREDNI", "high": "WYSOKI",
                "critical": "KRYTYCZNY"}  # fmt: skip
_VERDICT_PL = {"confirmed": "POTWIERDZONE", "false_positive": "FAŁSZYWY ALARM",
               "benign": "OCZEKIWANE"}  # fmt: skip
_TRACE_PL = {"ogar_runner": "plik runnera OGAR", "atomic_convention": "konwencja Atomic Red Team",
             "atomic_bundle": "artefakt testu z lokalnego pakietu atomics"}  # fmt: skip
_SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_pl = dco_incidents.plural_pl


def incident_headline(groups: list[IncidentGroup], operation_id: Any, ungrouped: int = 0) -> str:
    """ "3 incydenty, w tym 1 krytyczny; łącznie 11 ustaleń w 6 misjach": the incident count
    comes first, the finding count is what is behind it (this operation's findings only)."""
    mine = str(operation_id)
    findings = [f for g in groups for f in g.findings if f["operation_id"] == mine]
    missions = {f["mission_id"] for f in findings}
    n = len(groups)
    crit = sum(1 for g in groups if g.severity == "critical")
    high = sum(1 for g in groups if g.severity == "high")
    parts = []
    if crit:
        parts.append(f"{crit} {_pl(crit, 'krytyczny', 'krytyczne', 'krytycznych')}")
    if high:
        parts.append(f"{high} {_pl(high, 'wysoki', 'wysokie', 'wysokich')}")
    text = f"{n} {_pl(n, 'incydent', 'incydenty', 'incydentów')}"
    if parts:
        text += ", w tym " + ", ".join(parts)
    k, m = len(findings), len(missions)
    text += (
        f"; łącznie {k} {_pl(k, 'ustalenie', 'ustalenia', 'ustaleń')} "
        f"w {m} {_pl(m, 'misji', 'misjach', 'misjach')}"
    )
    if ungrouped:
        text += f"; ponadto {ungrouped} bez techniki ATT&CK (poza grupowaniem)"
    return text


def _incident_lines(
    facts: OperationFacts, operation_id: Any, since: datetime | None = None
) -> list[str]:
    """Each incident once, its member findings (of this operation) underneath."""
    mine = str(operation_id)
    groups = [
        g
        for g in facts.incidents
        if since is None
        or any(
            f["operation_id"] == mine and datetime.fromisoformat(f["created_at"]) >= since
            for f in g.findings
        )
    ]
    ungrouped = [m for m in facts.ungrouped if since is None or m.created_at >= since]
    if not groups and not ungrouped:
        return ["- brak"]
    out = [f"**Incydenty:** {incident_headline(groups, operation_id, len(ungrouped))}", ""]
    for g in groups:
        members = [f for f in g.findings if f["operation_id"] == mine]
        lead = max(members or g.findings, key=lambda f: _SEV_RANK.get(f["severity"], 0))
        where = f"host: {', '.join(g.hosts)}" if g.hosts else "host: nieustalony"
        n, m = len(g.findings), len(g.missions)
        out += [
            f"- **[{_SEVERITY_PL.get(g.severity, g.severity.upper())}] {lead['title']}** "
            f"(incydent `{g.incident_id}`; ATT&CK: {', '.join(g.techniques) or '—'}; {where}; "
            f"artefakt: {g.artifact or '—'}; {n} {_pl(n, 'ustalenie', 'ustalenia', 'ustaleń')} "
            f"w {m} {_pl(m, 'misji', 'misjach', 'misjach')}, "
            f"pierwsze {dco_incidents.first_date(g)}{', czas nieznany' if g.time_unknown else ''})"
        ]
        out += [
            f"  - `{f['ref']}` [{_SEVERITY_PL.get(f['severity'], f['severity'].upper())}] "
            f"{f['title']} (misja: {f['mission'] or '?'})"
            for f in members
        ]
        foreign = [f for f in g.findings if f["operation_id"] != mine]
        if foreign:
            names = ", ".join(sorted({f["operation"] for f in foreign}))
            out.append(f"  - to samo zdarzenie w innych operacjach: {len(foreign)} ({names})")
        for ctx in g.emulation["from_actions"]:
            out.append(
                f"  - Kontekst emulacji OGAR: {ctx.get('technique_id') or '?'} "
                f"'{ctx.get('test_name') or '?'}' na `{ctx.get('host')}` (to nie jest werdykt)"
            )
        for tr in g.emulation["traces"]:
            out.append(
                f"  - Wygląda na ślad emulacji ({_TRACE_PL.get(tr['kind'], tr['kind'])}): "
                f"`{tr['match']}` (kontekst, nie werdykt)"
            )
        if g.review:
            r = g.review
            verdict = _VERDICT_PL.get(r["verdict"], r["verdict"])
            out.append(
                f"  - Ocena analityka w tym incydencie: **{verdict}** "
                f"({r['reviewer']}) - {r['reason']}"
            )
    if ungrouped:
        out += ["", "Ustalenia bez techniki ATT&CK:"]
        out += [
            f"- `{m.id.replace('-', '')[:8]}` "
            f"[{_SEVERITY_PL.get(str(m.props.get('severity')), '?')}] "
            f"{m.props.get('title', '')} (misja: {m.mission_title or '?'})"
            for m in ungrouped
        ]
    return out


def _facts_text(operation: Operation, facts: OperationFacts, since: datetime | None) -> str:
    lines = [f"Operation {operation.name}, phase {operation.phase.value}."]
    lines += [
        f"Mission '{m.title}' is {m.status}."
        for m in facts.missions
        if since is None or as_utc(m.created_at) >= since or m.status != "closed"
    ]
    lines += [
        f"Hypothesis [{h.props['status']}]: {h.props['statement']}"
        for h in facts.of("hypothesis", since)
    ]
    mine = str(operation.id)
    for g in facts.incidents:
        members = [f for f in g.findings if f["operation_id"] == mine]
        if since is not None and not any(
            datetime.fromisoformat(f["created_at"]) >= since for f in members
        ):
            continue
        first = max(members or g.findings, key=lambda f: _SEV_RANK.get(f["severity"], 0))
        lines.append(
            f"Incident [{g.severity}]: {first['title']} ({len(g.findings)} findings in "
            f"{len(g.missions)} missions, hosts {', '.join(g.hosts) or 'unknown'})"
        )
    lines += [
        f"Finding without technique [{m.props.get('severity')}]: {m.props.get('title')}"
        for m in facts.ungrouped
        if since is None or m.created_at >= since
    ]
    lines += [f"Gap: {g.props['description'][:250]}" for g in facts.of("gap", since)]
    lines += [
        f"Open lead: {n.props['text'][:200]}"
        for n in facts.of("lead")
        if n.props["status"] == "open"
    ][:10]
    lines += [f"Pending approval: {a.summary}" for a in facts.actions if a.status == "pending"]
    return "\n".join(lines) or "Nothing happened in this period."


async def sitrep(deps: Deps, operation: Operation, *, hours: int = 24) -> str:
    """Daily situation report: what changed in the last ``hours``, and where the operation stands."""
    facts = await gather(deps, operation)
    since = datetime.now(UTC) - timedelta(hours=hours)
    now = datetime.now(UTC)
    summary = await _summary(deps, operation, _facts_text(operation, facts, since))
    new_missions = [m for m in facts.missions if as_utc(m.created_at) >= since]
    closed = [m for m in facts.missions if m.closed_at and as_utc(m.closed_at) >= since]
    concluded = [
        h
        for h in facts.of("hypothesis")
        if h.props["status"] in ("supported", "refuted", "inconclusive")
        and as_utc(h.updated_at) >= since
    ]
    out = [
        f"# SITREP — operacja {operation.name}",
        "",
        f"**Klauzula:** {operation.classification}  ",
        f"**Stan na:** {now:%Y-%m-%d %H:%M} UTC, okres: ostatnie {hours} h  ",
        f"**Faza:** {phases.TITLES[operation.phase]}",
        "",
        "## 1. Sytuacja",
        "",
        summary,
        "",
        "## 2. Działania w okresie",
        "",
        f"- Misje rozpoczęte: {len(new_missions)}, zamknięte: {len(closed)}, w toku: {sum(1 for m in facts.missions if m.status in ('open', 'running'))}",
        *[f"  - {m.title} ({m.status})" for m in new_missions],
        f"- Hipotezy rozstrzygnięte: {len(concluded)}",
        *[f"  - [{STATUS_PL[h.props['status']]}] {h.props['statement'][:200]}" for h in concluded],
        f"- Zapytania w ledgerze (cała operacja): {facts.ledger_total}, w tym odrzucone przez guard: {facts.ledger_rejected}",
        "",
        "## 3. Ustalenia w okresie",
        "",
        *_incident_lines(facts, operation.id, since),
        "",
        "## 4. Luki telemetryczne w okresie",
        "",
        *([f"- {g.props['description']}" for g in facts.of("gap", since)] or ["- brak nowych"]),
        "",
        "## 5. Tropy otwarte",
        "",
        *(
            [
                f"- `{short(n.id)}` {n.props['text']}"
                + (f" → {n.props['assignee']}" if n.props.get("assignee") else " (nieprzypisany)")
                for n in facts.of("lead")
                if n.props["status"] == "open"
            ]
            or ["- brak"]
        ),
        "",
        "## 6. Decyzje oczekujące (approval gate)",
        "",
        *(
            [
                f"- `{a.id}` {a.kind}: {a.summary} (wnioskował {a.requested_by})"
                for a in facts.actions
                if a.status == "pending"
            ]
            or ["- brak"]
        ),
        "",
        "## 7. Checklista bieżącej fazy",
        "",
        *[
            f"- [{'x' if i.done else ' '}] {i.text} — {i.detail}"
            for i in facts.checklist
            if i.phase == operation.phase
        ],
        "",
    ]
    text = "\n".join(out)
    await _audit(deps, operation, "dco.sitrep", {"hours": hours})
    return text


async def final_report(deps: Deps, operation: Operation) -> str:
    facts = await gather(deps, operation)
    summary = await _summary(deps, operation, _facts_text(operation, facts, None))
    verdicts: dict[str, int] = {}
    for h in facts.of("hypothesis"):
        verdicts[h.props["status"]] = verdicts.get(h.props["status"], 0) + 1
    s = operation.scope
    out = [
        f"# Raport końcowy — operacja {operation.name}",
        "",
        f"**Klauzula:** {operation.classification}  ",
        f"**Zakres:** `{', '.join(s.index_patterns)}`, {s.time_from:%Y-%m-%d %H:%M} – {s.time_to:%Y-%m-%d %H:%M} UTC  ",
        f"**Zespół:** {operation.team or '—'}",
        "",
        "## 1. Podsumowanie",
        "",
        summary,
        "",
        "## 2. Teren i widoczność",
        "",
        "| Sonda | Rodzaj | Segment | Kierunek | TLS | Community ID |",
        "|---|---|---|---|---|---|",
        *[
            f"| {x['name']} | {x['sensor_kind']} | {x.get('segment') or '?'} | {x['direction']} | {x['tls_visibility']} | {'tak' if x['community_id'] else 'nie'} |"
            for x in facts.sensors
        ],
        "",
        "Key terrain: "
        + (
            ", ".join(f"{t['name']} ({t['criticality']})" for t in facts.terrain) or "nie oznaczono"
        ),
        "",
        "## 3. Przebieg huntu",
        "",
        f"Misje: {len(facts.missions)}; hipotezy: "
        + (", ".join(f"{STATUS_PL.get(k, k)} {v}" for k, v in sorted(verdicts.items())) or "brak")
        + f"; zapytania: {facts.ledger_total} (odrzucone przez guard: {facts.ledger_rejected}).",
        "",
        *[
            f"- **{m.title}** — {m.status}" + (f": {m.summary}" if m.summary else "")
            for m in facts.missions
        ],
        "",
        "## 4. Ustalenia",
        "",
        *_incident_lines(facts, operation.id),
        "",
        "## 5. Luki telemetryczne",
        "",
        *(
            [f"- {g.props['description']} ({g.props['missing']})" for g in facts.of("gap")]
            or ["- brak"]
        ),
        "",
        "## 6. Pokrycie technik w fokusie",
        "",
        "| Technika | Host | Sieć | Reguły | Hunt | Luki |",
        "|---|---|---|---|---|---|",
        *[
            f"| {r.technique_id} {r.name} | {'tak' if r.host.available else ('NIE' if r.host.required else '—')} "
            f"| {'tak' if r.network.available else ('NIE' if r.network.required else '—')} "
            f"| {len(r.rules) + len(r.detection_candidates)} | {RESULT_PL.get(r.result, r.result)} | {'; '.join(r.gaps)} |"
            for r in facts.coverage[:40]
        ],
        "",
        "## 7. Rekomendacje",
        "",
        *recommendations(facts),
        "",
        "## 8. Detekcje przekazywane",
        "",
        *(
            [
                f"- `{short(c.id)}` [{c.props['kind']}] {c.props['title']} — {c.props['status']}; backtest: {c.props['backtest'].get('total_hits')} trafień, {c.props['backtest'].get('other_hits')} niezwiązanych"
                for c in facts.of("detection_candidate")
            ]
            or ["- brak"]
        ),
        "",
    ]
    await _audit(deps, operation, "dco.final_report", {})
    return "\n".join(out)


def recommendations(facts: OperationFacts) -> list[str]:
    """Hardening and visibility recommendations derived from findings and gaps (deterministic)."""
    out: list[str] = []
    for f in facts.of("finding"):
        p = f.props
        out.append(
            f"- **Zweryfikuj i usuń skutki:** {p['title']} — obiekty: {', '.join(p['entities']) or '—'}. "
            "OGAR nie prowadzi response; decyzja i działania należą do właściciela sieci."
        )
    seen: set[str] = set()
    for g in facts.of("gap"):
        key = f"{g.props['missing']}:{g.props.get('subject')}"
        if key in seen:
            continue
        seen.add(key)
        action = {
            "data_source": "Uruchom zbieranie brakującej telemetrii",
            "sensor_visibility": "Uzupełnij widoczność sond (położenie TAP/SPAN, kierunek, deszyfracja) albo dostaw sondę",
            "host_coverage": "Zainstaluj agenta na hostach bez telemetrii",
            "field": "Popraw parsowanie/mapowanie pól",
            "retention": "Wydłuż retencję",
            "other": "Usuń ograniczenie",
        }.get(g.props["missing"], "Usuń ograniczenie")
        out.append(f"- **{action}:** {g.props.get('subject') or g.props['description'][:120]}")
    for r in facts.coverage:
        if r.in_focus and not r.rules and r.telemetry_available:
            out.append(
                f"- **Zbuduj detekcję:** {r.technique_id} {r.name} — telemetria jest, reguły brak."
            )
    return out[:40] or ["- brak rekomendacji"]


async def handover_package(deps: Deps, operation: Operation) -> bytes:
    """ZIP for the network owner / SOC: report, findings, gaps, detections with triage guides,
    Navigator layers. Everything in it is already in the evidence store or the graphs."""
    facts = await gather(deps, operation)
    report = await final_report(deps, operation)
    async with deps.sessions() as session:
        layers = coverage.navigator_layers(
            await coverage.compute(session, operation, reviews=deps.reviews), operation.name
        )
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("README.md", _handover_readme(operation, facts))
        archive.writestr("raport_koncowy.md", report)
        archive.writestr(
            "findings.json",
            json.dumps(
                [
                    {"id": short(f.id), "mission": facts.title(f.mission_id), **f.props}
                    for f in facts.of("finding")
                ],
                indent=2,
                ensure_ascii=False,
            ),
        )
        archive.writestr(
            "luki_telemetryczne.json",
            json.dumps(
                [{"id": short(g.id), **g.props} for g in facts.of("gap")],
                indent=2,
                ensure_ascii=False,
            ),
        )
        archive.writestr(
            "rekomendacje.md", "# Rekomendacje\n\n" + "\n".join(recommendations(facts)) + "\n"
        )
        for name, layer in layers.items():
            archive.writestr(f"navigator/{name}.json", json.dumps(layer, indent=2))
        for cand in facts.of("detection_candidate"):
            for path, sha in cand.props["artifact_refs"].items():
                archive.writestr(f"detekcje/{short(cand.id)}/{path}", deps.query.load_blob(sha))
        for mission in facts.missions:
            if mission.report_md:
                archive.writestr(f"misje/{mission.id}.md", mission.report_md)
    await _audit(
        deps,
        operation,
        "dco.handover",
        {"findings": len(facts.of("finding")), "detections": len(facts.of("detection_candidate"))},
    )
    return buffer.getvalue()


def _handover_readme(operation: Operation, facts: OperationFacts) -> str:
    return "\n".join(
        [
            f"# Pakiet przekazania — operacja {operation.name}",
            "",
            f"Klauzula: {operation.classification}. Wygenerowano {datetime.now(UTC):%Y-%m-%d %H:%M} UTC przez OGAR.",
            "",
            "- `raport_koncowy.md` — raport z operacji",
            f"- `findings.json` — ustalenia ({len(facts.of('finding'))}), każde z listą obserwacji i dowodów",
            f"- `luki_telemetryczne.json` — luki ({len(facts.of('gap'))})",
            "- `rekomendacje.md` — rekomendacje hardeningu i widoczności",
            f"- `detekcje/<id>/` — reguły, testy/backtest i przewodniki triage ({len(facts.of('detection_candidate'))})",
            "- `navigator/*.json` — warstwy ATT&CK Navigator: telemetria, reguły, hunty, luki",
            "- `misje/*.md` — raporty PEAK z poszczególnych misji",
            "",
            "Reguły są w stanie *development*: przed wdrożeniem przejdź własny proces przeglądu.",
            "Sygnatury Suricata wdraża właściciel sond — OGAR niczego nie wysyła na sondy.",
            "",
        ]
    )


async def aar(deps: Deps, operation: Operation) -> str:
    """After-action review: what worked, which hypotheses were barren, which queries to reuse."""
    facts = await gather(deps, operation)
    hyps = facts.of("hypothesis")
    observations = facts.of("observation")
    async with deps.sessions() as session:
        ledger = {
            str(r.id): r
            for r in (
                await session.execute(
                    select(QueryLedgerRow).where(QueryLedgerRow.operation_id == operation.id)
                )
            ).scalars()
        }
    productive = {o.props["ledger_id"] for o in observations if o.props["stance"] == "supports"}
    barren = [h for h in hyps if h.props["status"] in ("refuted", "inconclusive")]
    out = [
        f"# AAR — operacja {operation.name}",
        "",
        f"**Klauzula:** {operation.classification}",
        "",
        "## Co zadziałało",
        "",
        *(
            [
                f"- {h.props['statement']} → potwierdzona"
                for h in hyps
                if h.props["status"] == "supported"
            ]
            or ["- brak potwierdzonych hipotez"]
        ),
        "",
        "## Hipotezy jałowe i dlaczego",
        "",
        *(
            [
                f"- [{STATUS_PL[h.props['status']]}] {h.props['statement']} — {h.props.get('conclusion_reason') or '?'}"
                for h in barren
            ]
            or ["- brak"]
        ),
        "",
        "## Zapytania do ponownego użycia",
        "",
        *(
            [
                f"- `{' '.join(ledger[i].query_text.split())}`"
                for i in sorted(productive)
                if i in ledger and ledger[i].language in ("esql", "eql")
            ]
            or ["- brak"]
        ),
        "",
        "## Jakość pracy systemu",
        "",
        f"- Zapytania: {facts.ledger_total}, odrzucone przez guard: {facts.ledger_rejected} "
        f"({round(100 * facts.ledger_rejected / facts.ledger_total) if facts.ledger_total else 0}%)",
        f"- Misje zamknięte: {sum(1 for m in facts.missions if m.status == 'closed')}/{len(facts.missions)}",
        f"- Luki telemetryczne zarejestrowane: {len(facts.of('gap'))}",
        "",
    ]
    await _audit(
        deps, operation, "dco.aar", {"supported": len(hyps) - len(barren), "barren": len(barren)}
    )
    return "\n".join(out)


async def _audit(deps: Deps, operation: Operation, action: str, detail: dict[str, Any]) -> None:
    async with deps.sessions() as session, session.begin():
        audit.record(
            session,
            actor=REPORTER,
            action=action,
            outcome="ok",
            object_ref=f"operation:{operation.id}",
            operation_id=operation.id,
            detail=detail,
        )
