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
from ogar.hunt.service import Snapshot, short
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
        "intents": "Wykonane intencje",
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
        "reuse": "Zapytania do ponownego użycia",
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
        "intents": "Intents executed",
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
        "reuse": "Queries worth reusing",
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


async def mission_tokens(deps: Deps, mission_id: uuid.UUID) -> tuple[int, int]:
    async with deps.sessions() as session:
        row = (
            await session.execute(
                select(
                    func.coalesce(func.sum(AgentStepRow.prompt_tokens), 0),
                    func.coalesce(func.sum(AgentStepRow.completion_tokens), 0),
                ).where(AgentStepRow.mission_id == mission_id)
            )
        ).one()
    return int(row[0]), int(row[1])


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
        mine = [i for i in intents if i.props["hypothesis_id"] == str(hyp.id)]
        if mine:
            out.append(f"**{t['intents']}:**")
            out.append("")
        for intent in mine:
            ip = intent.props
            out.append(
                f"- `{short(intent.id)}` ({ip['profile']}, {ip['status']}) {ip['description']}"
            )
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
    findings = snapshot.of("finding")
    if not findings:
        out += [f"_{t['none']}_", ""]
    for finding in findings:
        p = finding.props
        out += [
            f"#### [{p['severity'].upper()}] {p['title']}",
            "",
            p["description"],
            "",
            f"- {t['technique']}: {', '.join(p['technique_ids']) or t['none']}",
            f"- Entities: {', '.join(f'`{e}`' for e in p['entities']) or t['none']}",
            f"- {t['evidence']}:",
        ]
        for oid in p["observation_ids"]:
            cited_obs = observations.get(oid)
            if cited_obs is None:
                continue
            row = by_id.get(cited_obs.props["ledger_id"])
            out.append(f"  - `{short(oid)}` {cited_obs.props['text']}")
            if row is not None:
                out.append(f"    - sha256 `{row.evidence_ref}`")
                out.append(f"    - `{' '.join(row.query_text.split())}`")
                if row.language == "esql" and row.time_from and row.time_to:
                    link = deps.query.deep_link_for(
                        QueryRequest(
                            language=QueryLanguage.ESQL,
                            text=row.query_text,
                            time_range=TimeRange(
                                start=as_utc(row.time_from), end=as_utc(row.time_to)
                            ),
                        )
                    )
                    if link:
                        out.append(f"    - [Kibana Discover]({link})")
            for ref in cited_obs.props.get("net_session_refs", []):
                if ref.get("deep_link"):
                    cid = ref.get("community_id")
                    out.append(f"    - [Arkime]({ref['deep_link']}) community_id `{cid}`")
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
    prompt_tokens, completion_tokens = await mission_tokens(deps, mission_id)
    cited = {o.props["ledger_id"] for o in observations.values() if o.props["stance"] == "supports"}
    out += [f"## {t['knowledge']}", "", f"### {t['reuse']}", ""]
    out += [f"- `{' '.join(by_id[i].query_text.split())}`" for i in cited if i in by_id] or [
        f"_{t['none']}_"
    ]
    out += [
        "",
        f"### {t['metrics']}",
        "",
        f"- {t['queries']}: {len(ledger)} (ok {len(ok)}, rejected {len(rejected)}, "
        f"error {len(ledger) - len(ok) - len(rejected)})",
        f"- Tokens: prompt {prompt_tokens}, completion {completion_tokens}",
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
