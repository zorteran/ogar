"""Mission report in PEAK structure (Prepare / Execute / Act + Knowledge).

The body is assembled deterministically from the hunt graph, the ledger and the evidence
references, so every statement is traceable. Only the executive summary is written by the LLM,
from the same facts, in the configured output language.
"""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import func, select

from ogar.agents import prompts
from ogar.agents.deps import Deps
from ogar.agents.loop import run_agent
from ogar.backends.base import QueryLanguage, QueryRequest
from ogar.db.models import AgentStepRow, QueryLedgerRow, as_utc
from ogar.dco.incidents import first_date, load_environment_incidents, plural_pl
from ogar.domain.models import Operation, TimeRange
from ogar.emulation.context import mission_report_lines
from ogar.evidence.redact import clean_entities, clean_text
from ogar.graphs.kinds import finding_match_key, hypothesis_fact_context
from ogar.hunt.service import Snapshot, mission_window, short
from ogar.knowledge.assessment import assess
from ogar.llm.client import LLMError

L = {
    "pl": {
        "title": "Raport z misji huntingowej",
        "summary": "Podsumowanie",
        "prepare": "1. Przygotowanie",
        "execute": "2. Wykonanie",
        "act": "3. Wnioski i działania",
        "knowledge": "4. Wiedza na przyszłość",
        "operation": "Operacja",
        "mission_id": "ID misji",
        "window": "Okno czasowe misji",
        "window_own": "węższe niż okno operacji",
        "entities": "Obiekty",
        "source": "źródło",
        "tokens": "Tokeny",
        "tok_in": "wejściowe",
        "tok_cached": "z cache",
        "tok_out": "wyjściowe",
        "q_ok": "udane",
        "q_rejected": "odrzucone",
        "q_error": "błędy",
        "col_hits": "trafienia",
        "col_query": "zapytanie",
        "stances": {"supports": "potwierdza", "refutes": "obala", "neutral": "neutralne"},
        "profiles": {"host": "host", "network": "sieć", "pcap": "PCAP", "cti": "CTI"},
        "intent_status": {
            "pending": "oczekuje", "running": "w toku", "done": "wykonana", "failed": "nieudana",
        },
        "severities": {
            "info": "INFO", "low": "NISKA", "medium": "ŚREDNIA", "high": "WYSOKA",
            "critical": "KRYTYCZNA",
        },
        "input": "Wejście misji",
        "scope": "Zakres operacji",
        "hypotheses": "Hipotezy",
        "telemetry": "Telemetria",
        "technique": "Techniki",
        "verdict": "Werdykt",
        "reason": "Uzasadnienie",
        "known_context_all": "Znany kontekst: każde ustalenie tej hipotezy obejmuje obiekt opisany "
        "faktem analityka",
        "known_context_some": "Znany kontekst: część ustaleń tej hipotezy obejmuje obiekty opisane "
        "faktami analityków",
        "known_context_note": "Werdykt mówi, czy przewidziana aktywność wystąpiła, a nie czy jest "
        "złośliwa. Sam kontekst niczego nie rozstrzyga (wyjaśnia dopiero fakt z listą technik, "
        "patrz Ocena): porównaj ustalenia z oczekiwanym zachowaniem.",
        "assessment": "Ocena",
        "assessments": {
            "malicious": "ZŁOŚLIWA (analityk ocenił ustalenie jako potwierdzone)",
            "explained": "WYJAŚNIONA (aktywność prawdziwa, ale oczekiwana w tym środowisku)",
            "unassessed": "NIEOCENIONA (wymaga decyzji analityka)",
        },
        "explained_by": "Wyjaśniają fakty",
        "same_event": "to samo zdarzenie",
        "same_event_in": "w",
        "same_event_first": "pierwsze",
        "emulation_trace": "Wygląda na ślad emulacji",
        "trace_note": "kontekst, nie werdykt; prawdziwa aktywność może używać tych samych nazw",
        "trace_kinds": {
            "ogar_runner": "plik runnera OGAR",
            "atomic_convention": "konwencja Atomic Red Team",
            "atomic_bundle": "artefakt testu z lokalnego pakietu atomics",
        },
        "intents": "Wykonane intencje",
        "playbooks": "playbooki",
        "queries": "Zapytania",
        "findings": "Ustalenia (findings)",
        "evidence": "Dowody",
        "gaps": "Luki telemetryczne",
        "leads": "Tropy do dalszej analizy",
        "notes": "Notatki analityków",
        "metrics": "Metryki",
        "none": "brak",
        "no_summary": "(podsumowanie LLM niedostępne — poniżej fakty z grafu misji)",
        "ledger": "Rejestr zapytań (query ledger)",
        "classification": "Klauzula",
        "rows": "wiersze zwrócone przez to zapytanie (liczba zdarzeń/przepływów z tego zapytania; "
        "liczby w tekście obserwacji mogą pochodzić z innych zapytań)",
        "sessions": "sesje Arkime",
        "reuse": "Zapytania do ponownego użycia",
        "analyst_context": "Kontekst od analityka",
        "revoked": "odwołany",
        "review": "Ocena analityka",
        "verdicts": {
            "confirmed": "POTWIERDZONE", "false_positive": "FAŁSZYWY ALARM",
            "benign": "OCZEKIWANE (prawdziwe zdarzenie, normalne w tym środowisku)",
        },
        "proposals": "Propozycje faktów oczekujące na decyzję",
        "proposals_hint": "Nie są kontekstem dla agentów, dopóki człowiek ich nie zaakceptuje "
        "(`ogar asset fact accept` albo `reject`).",
        "proposed_by": "zaproponował",
        "warning": "UWAGA",
        "unsupported": "liczby niepotwierdzone przez dowód",
        "unlinked": "związek przyczynowy bez obserwacji łączącej",
        "causal_link": "obserwacja łącząca",
        "summary_claims": "podsumowanie zamknięcia misji",
        "status": {
            "supported": "POTWIERDZONA", "refuted": "ODRZUCONA", "inconclusive": "NIEROZSTRZYGNIĘTA",
            "open": "otwarta", "testing": "w toku",
        },
    },
    "en": {
        "title": "Hunt mission report",
        "summary": "Summary",
        "prepare": "1. Prepare",
        "execute": "2. Execute",
        "act": "3. Act",
        "knowledge": "4. Knowledge",
        "operation": "Operation",
        "mission_id": "Mission ID",
        "window": "Mission time window",
        "window_own": "narrower than the operation window",
        "entities": "Entities",
        "source": "source",
        "tokens": "Tokens",
        "tok_in": "prompt",
        "tok_cached": "cached",
        "tok_out": "completion",
        "q_ok": "ok",
        "q_rejected": "rejected",
        "q_error": "error",
        "col_hits": "hits",
        "col_query": "query",
        "stances": {"supports": "supports", "refutes": "refutes", "neutral": "neutral"},
        "profiles": {"host": "host", "network": "network", "pcap": "PCAP", "cti": "CTI"},
        "intent_status": {
            "pending": "pending", "running": "running", "done": "done", "failed": "failed",
        },
        "severities": {
            "info": "INFO", "low": "LOW", "medium": "MEDIUM", "high": "HIGH",
            "critical": "CRITICAL",
        },
        "input": "Mission input",
        "scope": "Operation scope",
        "hypotheses": "Hypotheses",
        "telemetry": "Telemetry",
        "technique": "Techniques",
        "verdict": "Verdict",
        "reason": "Reason",
        "known_context_all": "Known context: every finding of this hypothesis includes an entity "
        "described by an analyst fact",
        "known_context_some": "Known context: some findings of this hypothesis include entities "
        "described by analyst facts",
        "known_context_note": "The verdict says whether the predicted activity occurred, not "
        "whether it is malicious. Context alone decides nothing (only a fact with a technique "
        "list explains, see Assessment): compare the findings with the expected behaviour.",
        "assessment": "Assessment",
        "assessments": {
            "malicious": "MALICIOUS (an analyst confirmed a finding)",
            "explained": "EXPLAINED (real activity, expected in this environment)",
            "unassessed": "UNASSESSED (needs an analyst's decision)",
        },
        "explained_by": "Explained by facts",
        "same_event": "same event",
        "same_event_in": "in",
        "same_event_first": "first seen",
        "emulation_trace": "Looks like an emulation trace",
        "trace_note": "context, not a verdict; real activity may use the same names",
        "trace_kinds": {
            "ogar_runner": "OGAR runner file",
            "atomic_convention": "Atomic Red Team convention",
            "atomic_bundle": "artefact of a test in the local atomics bundle",
        },
        "intents": "Intents executed",
        "playbooks": "playbooks",
        "queries": "Queries",
        "findings": "Findings",
        "evidence": "Evidence",
        "gaps": "Telemetry gaps",
        "leads": "Leads",
        "notes": "Analyst notes",
        "metrics": "Metrics",
        "none": "none",
        "no_summary": "(LLM summary unavailable - facts from the mission graph follow)",
        "ledger": "Query ledger",
        "classification": "Classification",
        "rows": "rows returned by this query (events/flows counted by this query; numbers in the "
        "observation text may come from other queries)",
        "sessions": "Arkime sessions",
        "reuse": "Queries worth reusing",
        "analyst_context": "Analyst context",
        "revoked": "revoked",
        "review": "Analyst review",
        "verdicts": {
            "confirmed": "CONFIRMED", "false_positive": "FALSE POSITIVE",
            "benign": "BENIGN (real activity, expected in this environment)",
        },
        "proposals": "Proposed facts awaiting a decision",
        "proposals_hint": "They are not context for agents until a human accepts them "
        "(`ogar asset fact accept` or `reject`).",
        "proposed_by": "proposed by",
        "warning": "WARNING",
        "unsupported": "numbers not confirmed by the evidence",
        "unlinked": "causal claim without a linking observation",
        "causal_link": "linking observation",
        "summary_claims": "mission closing summary",
        "status": {
            "supported": "SUPPORTED", "refuted": "REFUTED", "inconclusive": "INCONCLUSIVE",
            "open": "open", "testing": "testing",
        },
    },
}  # fmt: skip


async def _ledger(deps: Deps, mission_id: uuid.UUID) -> list[QueryLedgerRow]:
    async with deps.sessions() as session:
        return list(
            (
                await session.execute(
                    select(QueryLedgerRow)
                    .where(QueryLedgerRow.mission_id == mission_id)
                    .order_by(QueryLedgerRow.created_at)
                )
            ).scalars()
        )


async def mission_usage(deps: Deps, mission_id: uuid.UUID) -> tuple[int, int, int]:
    """(prompt, completion, cached) tokens over all agent steps; cached is a subset of prompt."""
    async with deps.sessions() as session:
        row = (
            await session.execute(
                select(
                    func.coalesce(func.sum(AgentStepRow.prompt_tokens), 0),
                    func.coalesce(func.sum(AgentStepRow.completion_tokens), 0),
                    func.coalesce(func.sum(AgentStepRow.cached_tokens), 0),
                ).where(AgentStepRow.mission_id == mission_id)
            )
        ).one()
    return int(row[0]), int(row[1]), int(row[2])


async def mission_tokens(deps: Deps, mission_id: uuid.UUID) -> tuple[int, int]:
    prompt, completion, _ = await mission_usage(deps, mission_id)
    return prompt, completion


#: observations (with their DATA lines) given to the reporter model, those cited by findings first
MAX_FACT_OBSERVATIONS = 30


def _inline(text: str) -> str:
    """Text for an inline code span: no backtick may end it early."""
    return " ".join(text.replace("`", "'").split())


def claim_notes(t: dict[str, Any], props: dict[str, Any], *, indent: str = "") -> list[str]:
    """Visible notes for a node whose text the evidence check flagged: numbers or times that no
    cited result contains, and a causal claim no observation links."""
    notes = []
    if props.get("unsupported_numbers"):
        notes.append(
            f"{indent}**{t['warning']}:** {t['unsupported']}: "
            + ", ".join(f"`{n}`" for n in props["unsupported_numbers"][:12])
        )
    if props.get("unlinked_causal_claim"):
        notes.append(f"{indent}**{t['warning']}:** {t['unlinked']}")
    return notes


def _facts(snapshot: Snapshot) -> str:
    lines = [f"Mission: {snapshot.mission.title}", f"Input: {snapshot.mission.input_text[:500]}"]
    for hyp in snapshot.of("hypothesis"):
        p = hyp.props
        lines.append(
            f"Hypothesis [{p['status']}]: {p['statement']} "
            f"Reason: {clean_text(p.get('conclusion_reason') or '')}"
        )
    cited = {oid for f in snapshot.of("finding") for oid in f.props.get("observation_ids", [])}
    observations = sorted(snapshot.of("observation"), key=lambda o: str(o.id) not in cited)
    for obs in observations[:MAX_FACT_OBSERVATIONS]:
        p = obs.props
        lines.append(f"OBSERVATION {p['stance']} {short(obs.id)}: {clean_text(p['text'])[:300]}")
        if p.get("data_line"):
            lines.append(f"  {p['data_line'][:400]}")
    for finding in snapshot.of("finding"):
        p = finding.props
        lines.append(
            f"Finding [{p['severity']}]: {clean_text(p['title'])} - "
            f"{clean_text(p['description'])[:400]} "
            f"Entities: {', '.join(clean_entities(p['entities']))}"
        )
    lines += [f"Gap: {clean_text(g.props['description'])[:300]}" for g in snapshot.of("gap")]
    lines += [f"Lead: {clean_text(n.props['text'])[:200]}" for n in snapshot.of("lead")]
    return "\n".join(lines)


def arkime_lines(refs: list[dict[str, Any]], sessions_label: str) -> list[str]:
    """One line per distinct (deep link, community_id); repeats become a session count."""
    grouped: dict[tuple[str, Any], int] = {}
    for ref in refs:
        if ref.get("deep_link"):
            key = (ref["deep_link"], ref.get("community_id"))
            grouped[key] = grouped.get(key, 0) + 1
    return [
        f"    - [Arkime]({link}) community_id `{cid}`"
        + (f" ({count} {sessions_label})" if count > 1 else "")
        for (link, cid), count in grouped.items()
    ]


def _brief(text: str, limit: int = 120) -> str:
    """A hypothesis statement shortened for the places where its full text was already given."""
    flat = " ".join(text.split())
    return flat if len(flat) <= limit else flat[:limit].rstrip() + "…"


def cached_summary(report_md: str | None) -> str | None:
    """The executive summary of a stored report (the text between its summary heading and the
    Prepare heading), whichever language it was written in; ``None`` when there is none."""
    if not report_md:
        return None
    for table in L.values():
        for prepare in (table["prepare"], *_LEGACY_PREPARE):
            _head, sep, tail = report_md.partition(f"\n## {table['summary']}\n\n")
            if not sep:
                continue
            body, found, _ = tail.partition(f"\n\n## {prepare}\n")
            if found and body.strip() and body.strip() != table["no_summary"]:
                return body.strip()
    return None


#: Prepare headings of earlier report versions (the cached summary is found by them too)
_LEGACY_PREPARE = ("1. Prepare — przygotowanie",)


async def build_report(deps: Deps, operation: Operation, mission_id: uuid.UUID) -> str:
    """Write the executive summary (LLM), render the whole report and store it."""
    snapshot = await deps.hunt.snapshot(mission_id)
    summary = await _executive_summary(deps, operation, mission_id, snapshot)
    report = await render_report(deps, operation, mission_id, summary)
    await deps.hunt.save_report(mission_id, report)
    return report


async def current_report(deps: Deps, operation: Operation, mission_id: uuid.UUID) -> str | None:
    """The report as of now: the stored executive summary (LLM text, cached) around a freshly
    rendered body, so assessment, analyst reviews and known context are never stale (ADR-023).
    ``None`` when no report was ever built."""
    mission = await deps.hunt.get_mission(mission_id)
    if not mission.report_md:
        return None
    return await render_report(deps, operation, mission_id, cached_summary(mission.report_md))


async def _executive_summary(
    deps: Deps, operation: Operation, mission_id: uuid.UUID, snapshot: Snapshot
) -> str | None:
    t: dict[str, Any] = L[deps.settings.language]
    summary = t["no_summary"]
    # A thinking model can burn its whole output budget on reasoning and return no text;
    # the second attempt asks for the answer with reasoning switched off.
    no_thinking = {"reasoning_effort": "none", "chat_template_kwargs": {"enable_thinking": False}}
    for params in (deps.settings.llm.params_for("reporter"), no_thinking):
        try:
            result = await run_agent(
                deps.llm,
                model=deps.settings.llm.model_for("reporter"),
                system=prompts.load("reporter") + deps.language_directive(),
                user=_facts(snapshot),
                tools=[],
                max_steps=1,
                recorder=deps.recorder(
                    role="reporter", mission_id=mission_id, operation_id=operation.id
                ),
                llm_params=params,
            )
        except LLMError:
            break
        if result.final_text.strip():
            summary = result.final_text.strip()
            break
    return str(summary)


def _trace_lines(t: dict[str, Any], member: Any) -> list[str]:
    """Traces recognised from the finding's own data (context, never a verdict)."""
    return [
        f"- {t['emulation_trace']}: `{tr['match']}` ({t['trace_kinds'].get(tr['kind'], tr['kind'])}"
        f"{', ' + tr['technique_id'] if tr.get('technique_id') else ''}) - {t['trace_note']}"
        for tr in (member.traces if member is not None else [])
    ]


def _same_event_lines(
    t: dict[str, Any], language: str, incidents: Any, finding_id: Any, mission_id: uuid.UUID
) -> list[str]:
    """One line under a finding that belongs to an incident seen in other missions."""
    group = incidents.by_finding.get(str(finding_id))
    if group is None or not any(m["id"] != str(mission_id) for m in group.missions):
        return []
    n, m = group.size, len(group.missions)
    if language == "pl":
        counts = (
            f"{n} {plural_pl(n, 'ustalenie', 'ustalenia', 'ustaleń')} "
            f"{t['same_event_in']} {m} {plural_pl(m, 'misji', 'misjach', 'misjach')}"
        )
    else:
        counts = f"{n} finding{'s' * (n != 1)} {t['same_event_in']} {m} missions"
    return [f"- {t['same_event']}: {counts}, {t['same_event_first']} {first_date(group)}"]


async def render_report(
    deps: Deps, operation: Operation, mission_id: uuid.UUID, summary: str | None
) -> str:
    """The deterministic report. Everything but ``summary`` is computed from the graph, the
    ledger and the analysts' reviews and facts at call time."""
    t: dict[str, Any] = L[deps.settings.language]
    summary = summary or t["no_summary"]
    snapshot = await deps.hunt.snapshot(mission_id)
    ledger = await _ledger(deps, mission_id)
    by_id = {str(r.id): r for r in ledger}
    observations = {str(o.id): o for o in snapshot.of("observation")}
    intents = snapshot.of("intent")

    closing_notes = [
        f"{note} ({t['summary_claims']})"
        for note in claim_notes(t, await deps.hunt.mission_claims(mission_id))
    ]
    scope = operation.scope
    own = mission_window(snapshot.mission)
    window = own or TimeRange(start=scope.time_from, end=scope.time_to)
    out = [
        f"# {t['title']}: {snapshot.mission.title}",
        "",
        f"**{t['classification']}:** {snapshot.mission.classification}  ",
        f"**{t['operation']}:** {operation.name}  ",
        f"**{t['mission_id']}:** `{mission_id}`  ",
        f"**{t['window']}:** {window.start.isoformat()} — {window.end.isoformat()}"
        + (f" ({t['window_own']})" if own else ""),
        "",
        f"## {t['summary']}",
        "",
        summary,
        "",
        *closing_notes,
        *([""] if closing_notes else []),
        f"## {t['prepare']}",
        "",
        f"**{t['input']}:** {snapshot.mission.input_text}",
        "",
        f"**{t['scope']}:** `{', '.join(scope.index_patterns)}`, "
        f"{scope.time_from.isoformat()} — {scope.time_to.isoformat()}",
        "",
        f"### {t['hypotheses']}",
        "",
    ]
    for hyp in snapshot.of("hypothesis"):
        p = hyp.props
        out += [
            f"- **{short(hyp.id)}** {p['statement']}",
            f"  - {t['technique']}: {', '.join(p['technique_ids']) or t['none']}; "
            f"{t['telemetry']}: {', '.join(p['data_sources']) or t['none']}",
        ]
    out += ["", f"## {t['execute']}", ""]
    findings = snapshot.of("finding")
    context_refs = {r for f in findings for r in f.props.get("context_facts", [])}
    context_facts = {
        f.ref: f for f in await deps.knowledge.facts_by_refs(operation.environment, context_refs)
    }
    # ADR-023: the second axis of the verdict, computed from active facts and analyst reviews
    judged = await assess(
        deps.knowledge,
        deps.reviews,
        operation.environment,
        hypotheses=[(str(h.id), h.props) for h in snapshot.of("hypothesis")],
        findings=[(str(f.id), f.props) for f in findings],
    )
    for hyp in snapshot.of("hypothesis"):
        p = hyp.props
        out += [
            f"### {short(hyp.id)} — {t['status'][p['status']]}",
            "",
            _brief(p["statement"]),
            "",
            f"**{t['reason']}:** {clean_text(p.get('conclusion_reason') or '') or t['none']}",
            "",
            *[f"{note}\n" for note in claim_notes(t, p)],
        ]
        # a label next to the verdict, computed by the program: which analyst facts the
        # hypothesis' findings touch. It never changes the verdict (ADR-013, ADR-016).
        refs, covered = hypothesis_fact_context(str(hyp.id), [f.props for f in findings])
        known = [
            context_facts[r] for r in refs if r in context_facts and not context_facts[r].revoked_at
        ]
        if p["status"] == "supported" and known:
            label = t["known_context_all"] if covered else t["known_context_some"]
            listed = "; ".join(
                f'{f.subject} - "{f.statement}" ({f.author}, '
                f"{f.created_at.date().isoformat()}, fact {f.ref})"
                for f in known
            )
            out += [f"**{label}:** {listed}. {t['known_context_note']}", ""]
        verdict = judged.hypotheses[str(hyp.id)]
        if verdict.assessment is not None:
            line = f"**{t['assessment']}:** {t['assessments'][verdict.assessment]}"
            if verdict.explained_by:
                line += f". {t['explained_by']}: {', '.join(verdict.explained_by)}"
            out += [line, ""]
        mine = [i for i in intents if i.props["hypothesis_id"] == str(hyp.id)]
        if mine:
            out.append(f"**{t['intents']}:**")
            out.append("")
        for intent in mine:
            ip = intent.props
            out.append(
                f"- `{short(intent.id)}` ({t['profiles'].get(ip['profile'], ip['profile'])}, "
                f"{t['intent_status'].get(ip['status'], ip['status'])}) {ip['description']}"
            )
            if ip.get("playbooks"):
                out.append(f"  - {t['playbooks']}: {', '.join(ip['playbooks'])}")
            if outcome := clean_text(ip.get("outcome") or ""):
                out.append(f"  - {outcome}")
                out += [f"    - {note}" for note in claim_notes(t, ip)]
            for obs in (o for o in observations.values() if o.props["intent_id"] == str(intent.id)):
                op = obs.props
                out.append(
                    f"  - _{t['stances'].get(op['stance'], op['stance'])}_ `{short(obs.id)}`: "
                    f"{clean_text(op['text'])} "
                    f"(ledger `{short(op['ledger_id'])}`, sha256 `{op['evidence_ref'][:16]}…`)"
                )
                if op.get("data_line"):
                    out.append(f"    - `{_inline(op['data_line'])}`")
                out += [f"    - {note}" for note in claim_notes(t, op)]
        out.append("")
    out += [f"## {t['act']}", "", f"### {t['findings']}", ""]
    if not findings:
        out += [f"_{t['none']}_", ""]
    # analyst reviews of the same finding identity (also from earlier missions): an annotation
    reviews = await deps.reviews.reviews_for(
        operation.environment, [finding_match_key(f.props) for f in findings]
    )
    emulation_lines = await mission_report_lines(deps, operation, snapshot.mission, findings)
    incidents = await load_environment_incidents(deps, operation)
    for finding in findings:
        p = finding.props
        out += [
            f"#### [{t['severities'].get(p['severity'], p['severity'].upper())}] "
            f"{clean_text(p['title'])}",
            "",
            clean_text(p["description"]),
            "",
            *[f"{note}\n" for note in claim_notes(t, p)],
            f"- {t['technique']}: {', '.join(p['technique_ids']) or t['none']}",
            f"- {t['entities']}: "
            f"{', '.join(f'`{e}`' for e in clean_entities(p['entities'])) or t['none']}",
        ]
        # analyst-supplied facts matching the entities: context only, never a verdict
        for ref in p.get("context_facts", []):
            fact = context_facts.get(ref)
            if fact is not None:
                revoked = f", {t['revoked']}" if fact.revoked_at else ""
                out.append(
                    f"- {t['analyst_context']}: {fact.subject} = {fact.role} - "
                    f'"{fact.statement}" ({fact.author}, {fact.created_at.date().isoformat()}, '
                    f"fact {fact.ref}{revoked})"
                )
        out += emulation_lines.get(str(finding.id), [])  # OGAR's own emulation: context only
        out += _trace_lines(t, incidents.members.get(str(finding.id)))
        out += _same_event_lines(t, deps.settings.language, incidents, finding.id, mission_id)
        review = reviews.get(finding_match_key(p))
        if review is not None:
            out.append(
                f"- {t['review']}: **{t['verdicts'][review.verdict]}** "
                f"({review.reviewer}, {review.created_at.date().isoformat()}) - {review.reason}"
            )
        if p.get("causal_link"):
            out.append(f"- {t['causal_link']}: `{short(p['causal_link'])}`")
        out.append(f"- {t['evidence']}:")
        for oid in p["observation_ids"]:
            cited_obs = observations.get(oid)
            if cited_obs is None:
                continue
            row = by_id.get(cited_obs.props["ledger_id"])
            out.append(f"  - `{short(oid)}` {clean_text(cited_obs.props['text'])}")
            if cited_obs.props.get("data_line"):
                out.append(f"    - `{_inline(cited_obs.props['data_line'])}`")
            if row is not None:
                out.append(f"    - sha256 `{row.evidence_ref}`")
                if row.hit_count is not None:
                    out.append(f"    - {row.hit_count} {t['rows']}")
                if row.source and row.source != deps.query.primary_of(operation):
                    out.append(f"    - {t['source']} `{row.source}`")
                out.append(f"    - `{clean_text(' '.join(row.query_text.split()))}`")
                if row.language == "esql" and row.time_from and row.time_to:
                    link = deps.query.deep_link_for(
                        QueryRequest(
                            language=QueryLanguage.ESQL,
                            text=row.query_text,
                            time_range=TimeRange(
                                start=as_utc(row.time_from), end=as_utc(row.time_to)
                            ),
                        ),
                        row.source or deps.query.primary_of(operation),
                    )
                    if link:
                        out.append(f"    - [Kibana Discover]({link})")
            out += arkime_lines(cited_obs.props.get("net_session_refs", []), t["sessions"])
        out.append("")
    for kind, label, key in (("gap", "gaps", "description"), ("lead", "leads", "text")):
        out += [f"### {t[label]}", ""]
        nodes = snapshot.of(kind)
        out += [f"- `{short(n.id)}` {clean_text(n.props[key])}" for n in nodes] or [
            f"_{t['none']}_"
        ]
        out.append("")
    notes = snapshot.of("note")
    if notes:
        out += [f"### {t['notes']}", ""]
        out += [f"- ({n.props['author']}) {n.props['text']}" for n in notes]
        out.append("")

    ok = [r for r in ledger if r.status == "ok"]
    rejected = [r for r in ledger if r.status.startswith("rejected")]
    prompt_tokens, completion_tokens, cached_tokens = await mission_usage(deps, mission_id)
    cited = {o.props["ledger_id"] for o in observations.values() if o.props["stance"] == "supports"}
    out += [f"## {t['knowledge']}", "", f"### {t['reuse']}", ""]
    out += [
        f"- `{clean_text(' '.join(by_id[i].query_text.split()))}`" for i in cited if i in by_id
    ] or [f"_{t['none']}_"]
    proposals = [
        f
        for f in await deps.knowledge.list_facts(operation.environment, status="proposed")
        if f.source_ref == f"mission:{mission_id}"
    ]
    if proposals:
        out += ["", f"### {t['proposals']}", "", f"_{t['proposals_hint']}_", ""]
        for fact in proposals:
            expected = (
                f' [expected: "{fact.expected_behaviour}"]' if fact.expected_behaviour else ""
            )
            out.append(
                f"- `{fact.ref}` {fact.subject_kind} `{fact.subject}` = {fact.role} - "
                f'"{fact.statement}"{expected} ({t["proposed_by"]} {fact.proposed_by})'
            )
    out += [
        "",
        f"### {t['metrics']}",
        "",
        f"- {t['queries']}: {len(ledger)} ({t['q_ok']} {len(ok)}, "
        f"{t['q_rejected']} {len(rejected)}, "
        f"{t['q_error']} {len(ledger) - len(ok) - len(rejected)})",
        f"- {t['tokens']}: {t['tok_in']} {prompt_tokens} ({t['tok_cached']} {cached_tokens}), "
        f"{t['tok_out']} {completion_tokens}",
        f"- {t['intents']}: {len(intents)}",
        "",
        f"### {t['ledger']}",
        "",
        f"| # | status | {t['col_hits']} | sha256 | {t['col_query']} |",
        "|---|---|---|---|---|",
    ]
    for row in ledger:
        query = clean_text(" ".join(row.query_text.split())).replace("|", "\\|")[:160]
        hits = row.hit_count if row.hit_count is not None else ""
        out.append(
            f"| `{short(row.id)}` | {row.status} | {hits} "
            f"| `{(row.evidence_ref or '')[:12]}` | `{query}` |"
        )
    return "\n".join(out) + "\n"
