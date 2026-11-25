"""Hunt memory: what earlier hunts established, recalled when a new one starts.

Recall is by embedding similarity when an embedding model is configured (pgvector on
Postgres, cosine in Python elsewhere) and by lexical overlap otherwise - so the feature works
in a kit that has no embedding model at all.
"""

from __future__ import annotations

import hashlib
import math
import re
import uuid
from collections import Counter
from typing import Any

from pydantic import BaseModel
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from ogar.agents.deps import Deps
from ogar.db.models import HuntMemoryRow, QueryLedgerRow
from ogar.hunt.service import CLOSED, short
from ogar.llm.client import LLMError, embed_texts

_WORD = re.compile(r"[a-z0-9_.\-]{3,}")
_STOP = {
    "the",
    "and",
    "that",
    "with",
    "for",
    "will",
    "see",
    "then",
    "jest",
    "oraz",
    "jeśli",
    "się",
    "przez",
}


class Memory(BaseModel):
    id: str
    kind: str
    text: str
    meta: dict[str, Any]
    score: float


async def embed(deps: Deps, texts: list[str]) -> list[list[float]] | None:
    return await embed_texts(deps.settings.llm, texts, deps.embedding_transport)


def _is_postgres(session: AsyncSession) -> bool:
    return session.get_bind().dialect.name == "postgresql"


def _tokens(value: str) -> Counter[str]:
    return Counter(w for w in _WORD.findall(value.lower()) if w not in _STOP)


def lexical_score(query: str, document: str) -> float:
    """Cosine similarity over token counts: cheap, deterministic, good enough without a model."""
    a, b = _tokens(query), _tokens(document)
    if not a or not b:
        return 0.0
    dot = sum(a[t] * b[t] for t in a.keys() & b.keys())
    return dot / math.sqrt(sum(v * v for v in a.values()) * sum(v * v for v in b.values()))


def cosine(a: list[float], b: list[float]) -> float:
    norm = math.sqrt(sum(x * x for x in a)) * math.sqrt(sum(x * x for x in b))
    return sum(x * y for x, y in zip(a, b, strict=False)) / norm if norm else 0.0


async def remember_mission(deps: Deps, mission_id: uuid.UUID) -> int:
    """Distil a closed mission into memories: verdicts with reasons, productive queries, gaps."""
    snapshot = await deps.hunt.snapshot(mission_id)
    mission = snapshot.mission
    entries: list[tuple[str, str, dict[str, Any]]] = []
    for hyp in snapshot.of("hypothesis"):
        p = hyp.props
        if p["status"] in CLOSED:
            entries.append(
                (
                    "hypothesis",
                    f"{p['statement']} -> {p['status']}: {p.get('conclusion_reason') or ''}",
                    {
                        "verdict": p["status"],
                        "technique_ids": p["technique_ids"],
                        "data_sources": p["data_sources"],
                    },
                )
            )
    productive = {
        o.props["ledger_id"] for o in snapshot.of("observation") if o.props["stance"] == "supports"
    }
    async with deps.sessions() as session:
        rows = (
            (
                await session.execute(
                    select(QueryLedgerRow).where(QueryLedgerRow.mission_id == mission_id)
                )
            )
            .scalars()
            .all()
        )
    for row in rows:
        if str(row.id) in productive and row.language in ("esql", "eql", "ppl"):
            entries.append(
                (
                    "query",
                    " ".join(row.query_text.split()),
                    {"language": row.language, "hits": row.hit_count},
                )
            )
    for gap in snapshot.of("gap"):
        entries.append(("gap", gap.props["description"], {"missing": gap.props["missing"]}))
    if not entries:
        return 0
    try:
        vectors = await embed(deps, [text_ for _, text_, _ in entries])
    except LLMError:
        vectors = None
    added = 0
    async with deps.sessions() as session, session.begin():
        for i, (kind, text_, meta) in enumerate(entries):
            digest = hashlib.sha256(f"{kind}\n{text_}".encode()).hexdigest()
            exists = (
                await session.execute(
                    select(HuntMemoryRow.id).where(HuntMemoryRow.text_hash == digest)
                )
            ).first()
            if exists:
                continue
            memory_row = HuntMemoryRow(
                id=uuid.uuid4(),
                operation_id=mission.operation_id,
                mission_id=mission_id,
                kind=kind,
                text=text_,
                text_hash=digest,
                meta=meta | {"mission": mission.title, "mission_ref": short(mission_id)},
                embedding={"model": deps.settings.llm.embedding_model, "vector": vectors[i]}
                if vectors
                else None,
                classification=mission.classification,
            )
            session.add(memory_row)
            added += 1
            if vectors and _is_postgres(session):
                await session.flush()
                await session.execute(
                    text(
                        "UPDATE hunt_memory SET embedding_vec = CAST(:v AS vector) WHERE id = :id"
                    ),
                    {
                        "v": "[" + ",".join(f"{x:.6f}" for x in vectors[i]) + "]",
                        "id": memory_row.id,
                    },
                )
    return added


async def recall(
    deps: Deps, query: str, *, k: int = 5, kinds: tuple[str, ...] | None = None
) -> list[Memory]:
    """The k memories most relevant to ``query``."""
    try:
        vectors = await embed(deps, [query])
    except LLMError:
        vectors = None
    async with deps.sessions() as session:
        if vectors and _is_postgres(session):
            literal = "[" + ",".join(f"{x:.6f}" for x in vectors[0]) + "]"
            found = (
                await session.execute(
                    text(
                        "SELECT id, 1 - (embedding_vec <=> CAST(:v AS vector)) AS score FROM hunt_memory "
                        "WHERE embedding_vec IS NOT NULL ORDER BY embedding_vec <=> CAST(:v AS vector) LIMIT :k"
                    ),
                    {"v": literal, "k": k * 3},
                )
            ).all()
            scores = {row[0]: float(row[1]) for row in found}
            rows = list(
                (
                    await session.execute(
                        select(HuntMemoryRow).where(HuntMemoryRow.id.in_(list(scores)))
                    )
                ).scalars()
            )
            scored = [(scores[r.id], r) for r in rows]
        else:
            rows = list((await session.execute(select(HuntMemoryRow))).scalars())
            scored = [
                (
                    cosine(vectors[0], r.embedding["vector"])
                    if vectors and r.embedding
                    else lexical_score(query, r.text),
                    r,
                )
                for r in rows
            ]
    scored = [(s, r) for s, r in scored if s > 0.05 and (kinds is None or r.kind in kinds)]
    scored.sort(key=lambda sr: -sr[0])
    return [
        Memory(id=short(r.id), kind=r.kind, text=r.text, meta=r.meta, score=round(s, 3))
        for s, r in scored[:k]
    ]


def render(memories: list[Memory]) -> str:
    if not memories:
        return ""
    lines = ["RELEVANT PAST HUNTS (from hunt memory; verify, do not assume):"]
    lines += [
        f"- [{m.kind}] {m.text[:300]} (mission: {m.meta.get('mission', '?')})" for m in memories
    ]
    return "\n".join(lines)
