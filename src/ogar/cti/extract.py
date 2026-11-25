"""extractor: CTI report -> TTPs (validated against the local ATT&CK bundle), IOCs, actors.

Indicators, explicit technique IDs and actor names are found by the program. The LLM is used
for one thing only: mapping described behaviour to techniques - and every mapping must come
with a verbatim quote from the report and an ID whose name matches the bundle.
"""

from __future__ import annotations

import difflib
import hashlib
import re
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from pydantic import BaseModel, Field

from ogar.agents import prompts
from ogar.agents.deps import Deps
from ogar.agents.loop import Tool, ToolError, run_agent
from ogar.audit import log as audit
from ogar.cti.documents import Document, load_document
from ogar.cti.ioc import extract_iocs
from ogar.db.models import GraphNodeRow
from ogar.domain.models import Actor, Operation
from ogar.evidence import store as evidence
from ogar.graphs import store
from ogar.graphs.kinds import GLOBAL_SCOPE, CtiReport, Graph, Ioc, ThreatFocus
from ogar.llm.client import LLMError

EXTRACTOR = Actor(type="agent", id="extractor")
TECHNIQUE_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
CHUNK_CHARS = 6000
MAX_CHUNKS = 12


@dataclass
class Extraction:
    report_sha256: str
    title: str
    techniques: dict[str, str] = field(
        default_factory=dict
    )  # id -> how we know (quote / "explicit id")
    rejected: list[str] = field(default_factory=list)
    actors: list[str] = field(default_factory=list)  # external ids
    iocs: list[Ioc] = field(default_factory=list)
    chunks: int = 0
    llm_used: bool = False


class TtpArgs(BaseModel):
    technique_id: str = Field(description="ATT&CK ID, e.g. T1566.001")
    technique_name: str = Field(description="Name of that technique, e.g. Spearphishing Attachment")
    quote: str = Field(description="Passage copied exactly from the text (10-300 characters).")


class SearchArgs(BaseModel):
    keywords: str = Field(description="2-5 words describing the behaviour, e.g. 'scheduled task'.")


class DoneArgs(BaseModel):
    note: str = ""


def _norm(text: str) -> str:
    return " ".join(text.lower().split())


def chunk_text(text: str, size: int = CHUNK_CHARS) -> list[str]:
    paragraphs = [p.strip() for p in re.split(r"\n\s*\n", text) if p.strip()]
    chunks: list[str] = []
    current = ""
    for paragraph in paragraphs:
        while len(paragraph) > size:
            chunks.append(paragraph[:size])
            paragraph = paragraph[size:]
        if len(current) + len(paragraph) + 2 > size and current:
            chunks.append(current)
            current = ""
        current = f"{current}\n\n{paragraph}" if current else paragraph
    if current:
        chunks.append(current)
    return chunks


async def extract_report(
    deps: Deps,
    path: Path,
    *,
    operation: Operation | None = None,
    actor: Actor,
    use_llm: bool = True,
) -> Extraction:
    """Extract a report into the threat graph; with ``operation`` also add it to that
    operation's threat focus (so coverage and mission proposals pick it up)."""
    document = load_document(path)
    raw = path.read_bytes()  # noqa: ASYNC240 - one-off ingestion
    sha = hashlib.sha256(raw).hexdigest()
    result = Extraction(report_sha256=sha, title=document.title)

    async with deps.sessions() as session:
        technique_nodes = {
            n.props["technique_id"]: n
            for n in await store.nodes(
                session, graph=Graph.THREAT, scope=GLOBAL_SCOPE, kind="technique"
            )
            if not n.props.get("revoked") and not n.props.get("deprecated")
        }
        actor_nodes = await store.nodes(
            session, graph=Graph.THREAT, scope=GLOBAL_SCOPE, kind="actor"
        )

    # 1. explicit technique ids (text + structured), validated against the bundle
    for tid in sorted(
        set(TECHNIQUE_RE.findall(document.text)) | set(document.structured_techniques)
    ):
        if tid in technique_nodes:
            result.techniques[tid] = "explicit id in the report"
        else:
            result.rejected.append(f"{tid}: not a valid technique in the local ATT&CK bundle")

    # 2. actors by name/alias (word-boundary match; short aliases are too ambiguous)
    lowered = document.text.lower()
    wanted = {a.lower() for a in document.structured_actors}
    for node in actor_nodes:
        names = [node.props["name"], *node.props.get("aliases", [])]
        if any(
            (len(n) >= 5 and re.search(rf"(?<![\w-]){re.escape(n.lower())}(?![\w-])", lowered))
            or n.lower() in wanted
            for n in names
        ):
            result.actors.append(node.props["external_id"])

    # 3. indicators
    merged = {i.dedup_key(): i for i in extract_iocs(document.text)}
    merged.update({i.dedup_key(): i for i in document.structured_iocs})
    result.iocs = sorted(merged.values(), key=lambda i: i.dedup_key())

    # 4. described behaviour -> techniques (LLM, validated)
    chunks = chunk_text(document.text)[:MAX_CHUNKS] if use_llm and document.text.strip() else []
    result.chunks = len(chunks)
    for chunk in chunks:
        try:
            await _extract_chunk(deps, chunk, technique_nodes, result, operation)
            result.llm_used = True
        except LLMError as exc:
            result.rejected.append(f"LLM unavailable for a chunk: {exc}")
            break

    await _store(deps, document, raw, result, operation, actor)
    return result


async def _extract_chunk(
    deps: Deps,
    chunk: str,
    technique_nodes: dict[str, GraphNodeRow],
    result: Extraction,
    operation: Operation | None,
) -> None:
    norm_chunk = _norm(chunk)
    names = {tid: n.props["name"] for tid, n in technique_nodes.items()}
    summaries = {tid: n.props.get("summary", "") for tid, n in technique_nodes.items()}

    async def report_ttp(args: TtpArgs) -> str:
        tid = args.technique_id.strip().upper()
        if tid not in names:
            close = difflib.get_close_matches(
                args.technique_name, list(names.values()), n=3, cutoff=0.6
            )
            ids = [t for t, n in names.items() if n in close]
            raise ToolError(
                f"{tid} is not a valid ATT&CK technique."
                + (
                    f" Techniques with a similar name: {', '.join(f'{i} {names[i]}' for i in ids)}."
                    if ids
                    else ""
                )
            )
        ratio = difflib.SequenceMatcher(
            None, args.technique_name.lower(), names[tid].lower()
        ).ratio()
        if ratio < 0.55:
            raise ToolError(
                f"{tid} is '{names[tid]}', not '{args.technique_name}'. Use search_techniques to "
                "find the right ID, or drop it."
            )
        quote = _norm(args.quote)
        if len(quote) < 10 or quote not in norm_chunk:
            raise ToolError("the quote is not an exact passage of the text; copy it verbatim")
        result.techniques.setdefault(tid, args.quote.strip()[:300])
        return f"recorded {tid} {names[tid]}"

    async def search_techniques(args: SearchArgs) -> str:
        words = [w for w in re.findall(r"[a-z0-9]+", args.keywords.lower()) if len(w) > 2]
        scored = []
        for tid, name in names.items():
            hay = f"{name} {summaries[tid]}".lower()
            score = sum(3 if w in name.lower() else 1 for w in words if w in hay)
            if score:
                scored.append((score, tid))
        scored.sort(key=lambda s: (-s[0], s[1]))
        if not scored:
            return "no technique matches those keywords"
        return "\n".join(f"{tid} {names[tid]}: {summaries[tid][:140]}" for _, tid in scored[:8])

    async def done(args: DoneArgs) -> str:
        return "ok"

    found = ", ".join(sorted(result.techniques)) or "(none)"
    await run_agent(
        deps.llm,
        model=deps.settings.llm.model_for("extractor"),
        llm_params=deps.settings.llm.params_for("extractor"),
        system=prompts.load("extractor"),
        user=f"ALREADY FOUND: {found}\n\nTEXT:\n{chunk}",
        tools=[
            Tool("report_ttp", "Record one technique with a verbatim quote.", TtpArgs, report_ttp),
            Tool(
                "search_techniques",
                "Find ATT&CK techniques by keywords.",
                SearchArgs,
                search_techniques,
            ),
            Tool("done", "Nothing more in this piece.", DoneArgs, done, terminal=True),
        ],
        max_steps=14,
        context_budget=deps.settings.llm.context_budget,
        recorder=deps.recorder(
            role="extractor", mission_id=None, operation_id=operation.id if operation else None
        ),
    )


async def _store(
    deps: Deps,
    document: Document,
    raw: bytes,
    result: Extraction,
    operation: Operation | None,
    actor: Actor,
) -> None:
    classification = operation.classification if operation else deps.settings.classification.default
    async with deps.sessions() as session, session.begin():
        await evidence.register(
            session,
            deps.query.store,
            raw,
            media_type=document.media_type,
            classification=classification,
        )
        report_id = await store.upsert_node(
            session,
            graph=Graph.THREAT,
            scope=GLOBAL_SCOPE,
            kind="cti_report",
            props=CtiReport(
                title=document.title,
                sha256=result.report_sha256,
                media_type=document.media_type,
                technique_ids=sorted(result.techniques),
                actor_ids=result.actors,
                ioc_count=len(result.iocs),
            ),
            classification=classification,
            actor=actor,
        )
        existing = {
            n.dedup_key: n
            for n in await store.nodes(session, graph=Graph.THREAT, scope=GLOBAL_SCOPE, kind="ioc")
        }
        # the IOC lifecycle is its own: re-reporting never resurrects an expired or FP indicator
        fresh = [i for i in result.iocs if i.dedup_key() not in existing]
        ioc_ids = await store.upsert_nodes(
            session, graph=Graph.THREAT, scope=GLOBAL_SCOPE, kind="ioc", items=fresh,
            classification=classification, actor=actor,
        )  # fmt: skip
        ioc_ids.update(
            {
                i.dedup_key(): existing[i.dedup_key()].id
                for i in result.iocs
                if i.dedup_key() in existing
            }
        )
        edges: set[tuple[uuid.UUID, uuid.UUID, str]] = {
            (i, report_id, "reported_in") for i in ioc_ids.values()
        }
        tech_ids: list[uuid.UUID] = []
        for tid in result.techniques:
            node = await store.find_node(
                session, graph=Graph.THREAT, scope=GLOBAL_SCOPE, kind="technique", dedup_key=tid
            )
            if node is not None:
                tech_ids.append(node.id)
                edges.add((node.id, report_id, "reported_in"))
        actor_ids: list[uuid.UUID] = []
        for ext in result.actors:
            node = await store.find_node(
                session, graph=Graph.THREAT, scope=GLOBAL_SCOPE, kind="actor", dedup_key=ext.upper()
            )
            if node is not None:
                actor_ids.append(node.id)
                edges.add((node.id, report_id, "reported_in"))
        if len(actor_ids) == 1:  # one named actor: the report attributes its TTPs to it
            edges.update((actor_ids[0], t, "uses") for t in tech_ids)
            edges.update((i, actor_ids[0], "indicates") for i in ioc_ids.values())
        await store.upsert_edges(session, edges, actor=actor)
        if operation is not None:
            focus_node = await store.find_node(
                session,
                graph=Graph.ENV,
                scope=str(operation.id),
                kind="threat_focus",
                dedup_key="focus",
            )
            focus = ThreatFocus.model_validate(focus_node.props) if focus_node else ThreatFocus()
            focus.report_ids = sorted(set(focus.report_ids) | {result.report_sha256})
            focus.actor_ids = sorted(set(focus.actor_ids) | set(result.actors))
            await store.upsert_node(
                session, graph=Graph.ENV, scope=str(operation.id), kind="threat_focus", props=focus,
                classification=classification, actor=actor,
            )  # fmt: skip
        audit.record(
            session,
            actor=actor,
            action="cti.extract",
            outcome="ok",
            object_ref=f"cti_report:{result.report_sha256}",
            operation_id=operation.id if operation else None,
            detail={
                "title": document.title,
                "techniques": sorted(result.techniques),
                "actors": result.actors,
                "iocs": len(result.iocs),
                "rejected": result.rejected[:20],
            },
        )
