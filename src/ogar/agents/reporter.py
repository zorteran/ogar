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
from ogar.domain.models import Operation, TimeRange
from ogar.emulation.context import mission_report_lines
from ogar.graphs.kinds import finding_match_key, hypothesis_fact_context
from ogar.hunt.service import Snapshot, short
from ogar.knowledge.assessment import assess
from ogar.llm.client import LLMError

L = {
    "pl": {
        "title": "Raport z misji huntingowej",
        "summary": "Podsumowanie",
        "prepare": "1. Prepare — przygotowanie",
        "execute": "2. Execute — wykonanie",
        "act": "3. Act — wnioski i działania",
        "knowledge": "4. Knowledge — wiedza na przyszłość",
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


def _facts(snapshot: Snapshot) -> str:
    lines = [f"Mission: {snapshot.mission.title}", f"Input: {snapshot.mission.input_text[:500]}"]
    for hyp in snapshot.of("hypothesis"):
        p = hyp.props
        lines.append(
            f"Hypothesis [{p['status']}]: {p['statement']} Reason: {p.get('conclusion_reason')}"
        )
    for finding in snapshot.of("finding"):
        p = finding.props
        lines.append(
            f"Finding [{p['severity']}]: {p['title']} - {p['description'][:400]} "
            f"Entities: {', '.join(p['entities'])}"
        )
    lines += [f"Gap: {g.props['description'][:300]}" for g in snapshot.of("gap")]
    lines += [f"Lead: {n.props['text'][:200]}" for n in snapshot.of("lead")]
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


async def build_report(deps: Deps, operation: Operation, mission_id: uuid.UUID) -> str:
    t: dict[str, Any] = L[deps.settings.language]
    snapshot = await deps.hunt.snapshot(mission_id)
    ledger = await _ledger(deps, mission_id)
    by_id = {str(r.id): r for r in ledger}
    observations = {str(o.id): o for o in snapshot.of("observation")}
    intents = snapshot.of("intent")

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

    scope = operation.scope
    out = [
        f"# {t['title']}: {snapshot.mission.title}",
        "",
        f"**{t['classification']}:** {snapshot.mission.classification}  ",
        f"**Operacja / Operation:** {operation.name}  ",
        f"**Mission ID:** `{mission_id}`",
        "",
        f"## {t['summary']}",
        "",
        summary,
        "",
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
            f"{p['statement']}",
            "",
            f"**{t['reason']}:** {p.get('conclusion_reason') or t['none']}",
            "",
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
                f"- `{short(intent.id)}` ({ip['profile']}, {ip['status']}) {ip['description']}"
            )
            if ip.get("playbooks"):
                out.append(f"  - {t['playbooks']}: {', '.join(ip['playbooks'])}")
            if ip.get("outcome"):
                out.append(f"  - {ip['outcome']}")
            for obs in (o for o in observations.values() if o.props["intent_id"] == str(intent.id)):
                op = obs.props
                out.append(
                    f"  - _{op['stance']}_ `{short(obs.id)}`: {op['text']} "
                    f"(ledger `{short(op['ledger_id'])}`, sha256 `{op['evidence_ref'][:16]}…`)"
                )
        out.append("")
    out += [f"## {t['act']}", "", f"### {t['findings']}", ""]
    if not findings:
        out += [f"_{t['none']}_", ""]
    # analyst reviews of the same finding identity (also from earlier missions): an annotation
    reviews = await deps.reviews.reviews_for(
        operation.environment, [finding_match_key(f.props) for f in findings]
    )
    emulation_lines = await mission_report_lines(deps, operation, snapshot.mission, findings)
    for finding in findings:
        p = finding.props
        out += [
            f"#### [{p['severity'].upper()}] {p['title']}",
            "",
            p["description"],
            "",
            f"- {t['technique']}: {', '.join(p['technique_ids']) or t['none']}",
            f"- Entities: {', '.join(f'`{e}`' for e in p['entities']) or t['none']}",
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
        review = reviews.get(finding_match_key(p))
        if review is not None:
            out.append(
                f"- {t['review']}: **{t['verdicts'][review.verdict]}** "
                f"({review.reviewer}, {review.created_at.date().isoformat()}) - {review.reason}"
            )
        out.append(f"- {t['evidence']}:")
        for oid in p["observation_ids"]:
            cited_obs = observations.get(oid)
            if cited_obs is None:
                continue
            row = by_id.get(cited_obs.props["ledger_id"])
            out.append(f"  - `{short(oid)}` {cited_obs.props['text']}")
            if row is not None:
                out.append(f"    - sha256 `{row.evidence_ref}`")
                if row.hit_count is not None:
                    out.append(f"    - {row.hit_count} {t['rows']}")
                if row.source and row.source != deps.query.primary_of(operation):
                    out.append(f"    - source `{row.source}`")
                out.append(f"    - `{' '.join(row.query_text.split())}`")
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
        out += [f"- `{short(n.id)}` {n.props[key]}" for n in nodes] or [f"_{t['none']}_"]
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
    out += [f"- `{' '.join(by_id[i].query_text.split())}`" for i in cited if i in by_id] or [
        f"_{t['none']}_"
    ]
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
        f"- {t['queries']}: {len(ledger)} (ok {len(ok)}, rejected {len(rejected)}, "
        f"error {len(ledger) - len(ok) - len(rejected)})",
        f"- Tokens: prompt {prompt_tokens} (cached {cached_tokens}), completion {completion_tokens}",
        f"- {t['intents']}: {len(intents)}",
        "",
        f"### {t['ledger']}",
        "",
        "| # | status | hits | sha256 | query |",
        "|---|---|---|---|---|",
    ]
    for row in ledger:
        query = " ".join(row.query_text.split()).replace("|", "\\|")[:160]
        hits = row.hit_count if row.hit_count is not None else ""
        out.append(
            f"| `{short(row.id)}` | {row.status} | {hits} "
            f"| `{(row.evidence_ref or '')[:12]}` | `{query}` |"
        )
    report = "\n".join(out) + "\n"
    await deps.hunt.save_report(mission_id, report)
    return report
