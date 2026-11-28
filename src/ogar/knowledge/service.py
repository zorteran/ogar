"""KnowledgeService: environment-scoped assets and analyst facts, plus the deterministic lookup.

Facts are append-only: the API has ``add_fact`` and ``revoke_fact`` and nothing that edits one.
Matching is done here, in code; an LLM never decides whether a fact applies.
"""

from __future__ import annotations

import ipaddress
import re
import uuid
from collections.abc import Iterable, Sequence
from datetime import UTC, datetime
from functools import lru_cache
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ogar.attack.stix_loader import TechniqueStatus, validate_technique_id
from ogar.audit import log as audit
from ogar.db.models import AssetFactRow, AssetRow, as_utc
from ogar.db.session import SessionFactory
from ogar.domain.models import Actor
from ogar.graphs.kinds import normalise_host
from ogar.knowledge.models import (
    MAX_EXPECTED,
    MAX_EXPLAINS,
    MAX_STATEMENT,
    AssetInput,
    AssetKind,
    AssetView,
    FactStatus,
    FactView,
    HostMention,
    MatchedFact,
    Origin,
    Role,
    SubjectKind,
)
from ogar.knowledge.subjects import (
    SubjectError,
    compile_domain_matcher,
    compile_process_matcher,
    detect_kind,
    extract_entities,
    find_domains,
    find_processes,
    meaningless_address,
    normalise_asset_key,
    normalise_subject,
    parse_ip,
    parse_valid_until,
)

MAX_REASON = 500
MAX_MATCHES = 8
MAX_ENTITIES_PER_CALL = 50
MAX_SEEN_IN = 50
MAX_NAMES = 50
_ASSET_LOAD_CAP = 20_000


class KnowledgeError(ValueError):
    """Invalid input or unknown object; the message is meant for the person who typed it."""


def fact_ref(fact_id: uuid.UUID) -> str:
    return str(fact_id).replace("-", "")[:8]


def _view(row: AssetFactRow) -> FactView:
    return FactView(
        id=str(row.id),
        ref=fact_ref(row.id),
        environment=row.environment,
        subject_kind=row.subject_kind,
        subject=row.subject,
        role=row.role,
        statement=row.statement,
        expected_behaviour=row.expected_behaviour,
        author=f"{row.author_type}:{row.author_id}",
        created_at=as_utc(row.created_at),
        valid_until=as_utc(row.valid_until) if row.valid_until else None,
        revoked_at=as_utc(row.revoked_at) if row.revoked_at else None,
        revoked_by=row.revoked_by,
        classification=row.classification,
        status=row.status,
        proposed_by=row.proposed_by,
        source_ref=row.source_ref,
        decided_by=row.decided_by,
        decided_at=as_utc(row.decided_at) if row.decided_at else None,
        decision_reason=row.decision_reason,
        explains_techniques=list(row.explains_techniques or []),
    )


def _asset_view(row: AssetRow) -> AssetView:
    return AssetView(
        id=str(row.id),
        environment=row.environment,
        kind=row.kind,
        key=row.key,
        names=list(row.names or []),
        ips=list(row.ips or []),
        os=row.os,
        first_seen=as_utc(row.first_seen),
        last_seen=as_utc(row.last_seen),
        seen_in=list(row.seen_in or []),
        origin=row.origin,
        classification=row.classification,
        roles=[str(r) for r in row.roles or []],
    )


def _active(row: AssetFactRow, at: datetime) -> bool:
    """Context only: a fact that is proposed or rejected is never active (ADR-016)."""
    if row.status != FactStatus.ACTIVE:
        return False
    if row.revoked_at is not None and as_utc(row.revoked_at) <= at:
        return False
    return row.valid_until is None or as_utc(row.valid_until) > at


@lru_cache(maxsize=32)
def _process_matcher(names: tuple[str, ...]) -> re.Pattern[str] | None:
    return compile_process_matcher(names)


@lru_cache(maxsize=32)
def _domain_matcher(names: tuple[str, ...]) -> re.Pattern[str] | None:
    return compile_domain_matcher(names)


class _Index:
    """In-memory view of the active facts (and the name<->IP links of assets) of an environment."""

    def __init__(self, facts: Sequence[AssetFactRow], assets: Sequence[AssetRow]) -> None:
        self.by_host: dict[str, list[AssetFactRow]] = {}
        self.by_ip: dict[str, list[AssetFactRow]] = {}
        self.by_account: dict[str, list[AssetFactRow]] = {}
        self.by_process: dict[str, list[AssetFactRow]] = {}
        self.by_domain: dict[str, list[AssetFactRow]] = {}
        self.cidrs: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, AssetFactRow]] = []
        for fact in facts:
            if fact.subject_kind == SubjectKind.HOST:
                self.by_host.setdefault(fact.subject, []).append(fact)
            elif fact.subject_kind == SubjectKind.IP:
                self.by_ip.setdefault(fact.subject, []).append(fact)
            elif fact.subject_kind == SubjectKind.ACCOUNT:
                self.by_account.setdefault(fact.subject, []).append(fact)
            elif fact.subject_kind == SubjectKind.PROCESS:
                self.by_process.setdefault(fact.subject, []).append(fact)
            elif fact.subject_kind == SubjectKind.DOMAIN:
                self.by_domain.setdefault(fact.subject, []).append(fact)
            elif fact.subject_kind == SubjectKind.CIDR:
                self.cidrs.append((ipaddress.ip_network(fact.subject, strict=False), fact))
        self.name_ips: dict[str, set[str]] = {}
        self.ip_names: dict[str, set[str]] = {}
        for asset in assets:
            if asset.kind not in (AssetKind.HOST, AssetKind.IP):
                continue
            names = {normalise_host(n) for n in asset.names or [] if str(n).strip()}
            ips = {ip for i in asset.ips or [] if (ip := parse_ip(str(i)))}
            if asset.kind == AssetKind.HOST:
                names.add(asset.key)
            else:
                ips.add(asset.key)
            for name in names:
                self.name_ips.setdefault(name, set()).update(ips)
            for ip in ips:
                self.ip_names.setdefault(ip, set()).update(names)
        self.known_hosts: set[str] = set(self.by_host)
        for ip, names in self.ip_names.items():
            if self._ip_facts(ip):
                self.known_hosts |= names
        self.known_accounts: set[str] = set(self.by_account)
        # one compiled alternation per kind, cached by the set of names so it is rebuilt only
        # when the facts of that kind change
        self.process_re = _process_matcher(tuple(sorted(self.by_process)))
        self.domain_re = _domain_matcher(tuple(sorted(self.by_domain)))

    def entities_in_text(self, text: str) -> list[str]:
        """What ``text`` mentions that a fact can be about: process names and domains we hold
        facts about (first: they are rare and specific), IPs, known hosts and accounts."""
        found = [*find_processes(self.process_re, text), *find_domains(self.domain_re, text)]
        found += extract_entities(text, self.known_hosts, self.known_accounts)
        return found

    def _domain_facts(self, host: str) -> list[tuple[int, int, AssetFactRow]]:
        """(rank, -labels, fact) for domain facts that ``host`` equals (rank 0) or ends with."""
        labels = host.split(".")
        out: list[tuple[int, int, AssetFactRow]] = []
        for i in range(len(labels) - 1):
            suffix = ".".join(labels[i:])
            for fact in self.by_domain.get(suffix, []):
                out.append((0 if i == 0 else 2, -(len(labels) - i), fact))
        return out

    def _ip_facts(self, ip: str) -> list[tuple[int, int, AssetFactRow]]:
        """(rank, -prefix, fact): rank 0 = exact IP, 2 = CIDR (longer prefix first)."""
        out: list[tuple[int, int, AssetFactRow]] = [(0, 0, f) for f in self.by_ip.get(ip, [])]
        addr = ipaddress.ip_address(ip)
        for network, fact in self.cidrs:
            if addr.version == network.version and addr in network:
                out.append((2, -network.prefixlen, fact))
        return out

    def match(self, entities: Iterable[str]) -> list[MatchedFact]:
        best: dict[uuid.UUID, tuple[tuple[int, int, float], MatchedFact]] = {}

        def offer(rank: int, prefix: int, fact: AssetFactRow, entity: str, via: str) -> None:
            key = (rank, prefix, -as_utc(fact.created_at).timestamp())
            if fact.id not in best or key < best[fact.id][0]:
                best[fact.id] = (key, _matched(fact, entity, via))

        for raw in list(entities)[:MAX_ENTITIES_PER_CALL]:
            entity = str(raw).strip()
            if not entity or len(entity) > 255:
                continue
            ip = parse_ip(entity)
            if ip is not None:
                for rank, prefix, fact in self._ip_facts(ip):
                    offer(rank, prefix, fact, entity, "exact" if rank == 0 else "cidr")
                for name in self.ip_names.get(ip, ()):
                    for fact in self.by_host.get(name, []):
                        offer(1, 0, fact, entity, "asset")
                continue
            lower = entity.lower()
            for fact in self.by_account.get(lower, []):
                offer(0, 0, fact, entity, "exact")
            for name in find_processes(self.process_re, entity):
                for fact in self.by_process.get(name, []):
                    offer(0, 0, fact, entity, "exact")
            for domain in find_domains(self.domain_re, entity):
                for rank, prefix, fact in self._domain_facts(domain):
                    offer(rank, prefix, fact, entity, "exact" if rank == 0 else "suffix")
            if "\\" in entity or "@" in entity:
                continue
            host = normalise_host(lower)
            for fact in self.by_host.get(host, []):
                offer(0, 0, fact, entity, "exact")
            for linked in self.name_ips.get(host, ()):
                for rank, prefix, fact in self._ip_facts(linked):
                    offer(
                        rank + 1 if rank == 0 else rank,
                        prefix,
                        fact,
                        entity,
                        "asset" if rank == 0 else "cidr",
                    )
        ranked = sorted(best.values(), key=lambda pair: pair[0])
        return [m for _, m in ranked][:MAX_MATCHES]


def _matched(fact: AssetFactRow, entity: str, via: str) -> MatchedFact:
    return MatchedFact(
        entity=entity,
        fact_id=fact_ref(fact.id),
        role=fact.role,
        statement=fact.statement,
        expected_behaviour=fact.expected_behaviour,
        author=f"{fact.author_type}:{fact.author_id}",
        created_at=as_utc(fact.created_at),
        subject=fact.subject,
        subject_kind=fact.subject_kind,
        via=via,
        explains_techniques=list(fact.explains_techniques or []),
    )


def _merge_unique(old: Iterable[Any], new: Iterable[Any], cap: int) -> list[Any]:
    out = list(old)
    for item in new:
        if item not in out:
            out.append(item)
    return out[-cap:] if len(out) > cap else out


class KnowledgeService:
    def __init__(self, sessions: SessionFactory, classification: str = "JAWNE") -> None:
        self._sessions = sessions
        self._classification = classification

    # ------------------------------------------------------------------ facts

    def _build_row(
        self,
        environment: str,
        *,
        subject: str,
        role: str,
        statement: str,
        actor: Actor,
        kind: str | None,
        expected: str | None,
        valid_until: datetime | str | None,
        status: FactStatus,
        source_ref: str | None = None,
        explains: list[str] | None = None,
    ) -> AssetFactRow:
        try:
            role_value = Role(role).value
        except ValueError as exc:
            raise KnowledgeError(
                f"unknown role {role!r}; allowed: {', '.join(r.value for r in Role)}"
            ) from exc
        statement = " ".join(statement.split())
        if not statement:
            raise KnowledgeError("the statement (note) is empty")
        if len(statement) > MAX_STATEMENT:
            raise KnowledgeError(f"the statement is longer than {MAX_STATEMENT} characters")
        expected = " ".join(expected.split()) if expected else None
        if expected and len(expected) > MAX_EXPECTED:
            raise KnowledgeError(f"expected behaviour is longer than {MAX_EXPECTED} characters")
        try:
            subject_kind = SubjectKind(kind) if kind else detect_kind(subject)
            normalised = normalise_subject(subject_kind, subject)
            until = parse_valid_until(valid_until)
        except (SubjectError, ValueError) as exc:
            raise KnowledgeError(str(exc)) from exc
        return AssetFactRow(
            id=uuid.uuid4(),
            environment=environment,
            subject_kind=subject_kind.value,
            subject=normalised,
            role=role_value,
            statement=statement,
            expected_behaviour=expected,
            author_type=actor.type,
            author_id=actor.id,
            valid_until=until,
            classification=self._classification,
            status=status.value,
            proposed_by=str(actor) if status is FactStatus.PROPOSED else None,
            source_ref=source_ref,
            explains_techniques=explains or None,
        )

    async def normalise_explains(
        self, ids: Iterable[str] | None, session: AsyncSession | None = None
    ) -> list[str]:
        """Upper-case, sorted, deduplicated ATT&CK ids, each checked against the local STIX
        bundle (ADR-023). An unknown, malformed, revoked or deprecated id is an error."""
        wanted = sorted({str(t).strip().upper() for t in ids or [] if str(t).strip()})
        if len(wanted) > MAX_EXPLAINS:
            raise KnowledgeError(f"a fact may explain at most {MAX_EXPLAINS} techniques")
        if not wanted:
            return []

        async def check(db: AsyncSession) -> None:
            for tid in wanted:
                status = await validate_technique_id(db, tid)
                if status is not TechniqueStatus.VALID:
                    raise KnowledgeError(
                        f"technique id {tid!r} is {status.value} in the local ATT&CK bundle"
                    )

        if session is not None:
            await check(session)
        else:
            async with self._sessions() as own:
                await check(own)
        return wanted

    async def add_fact(
        self,
        environment: str,
        *,
        subject: str,
        role: str,
        statement: str,
        actor: Actor,
        kind: str | None = None,
        expected: str | None = None,
        valid_until: datetime | str | None = None,
        explains_techniques: Iterable[str] | None = None,
    ) -> FactView:
        explains = await self.normalise_explains(explains_techniques)
        row = self._build_row(
            environment,
            subject=subject,
            role=role,
            statement=statement,
            actor=actor,
            kind=kind,
            expected=expected,
            valid_until=valid_until,
            status=FactStatus.ACTIVE,
            explains=explains,
        )
        async with self._sessions() as session, session.begin():
            session.add(row)
            audit.record(
                session,
                actor=actor,
                action="asset_fact.add",
                outcome="ok",
                object_ref=f"asset_fact:{fact_ref(row.id)}",
                detail={
                    "environment": environment,
                    "subject_kind": row.subject_kind,
                    "subject": row.subject,
                    "role": row.role,
                    "valid_until": row.valid_until.isoformat() if row.valid_until else None,
                    "explains_techniques": row.explains_techniques or [],
                },
            )
            await session.flush()
            return _view(row)

    # ---- proposals (ADR-016): a proposed fact is never context until a human accepts it

    async def propose_fact(
        self,
        environment: str,
        *,
        subject: str,
        role: str,
        statement: str,
        actor: Actor,
        kind: str | None = None,
        expected: str | None = None,
        source_ref: str | None = None,
        session: AsyncSession | None = None,
        explains_techniques: Iterable[str] | None = None,
    ) -> FactView:
        """Store a fact as ``proposed``. Any actor may propose; it informs nobody until a human
        accepts it. Pass ``session`` to make it part of the caller's transaction."""
        if (why := meaningless_address(subject)) is not None:
            raise KnowledgeError(
                f"{subject.strip()!r} is a {why} address: it cannot be the subject of a proposed "
                "fact (an analyst may still record a fact about it by hand)"
            )
        explains = await self.normalise_explains(explains_techniques, session)
        row = self._build_row(
            environment,
            subject=subject,
            role=role,
            statement=statement,
            actor=actor,
            kind=kind,
            expected=expected,
            valid_until=None,
            status=FactStatus.PROPOSED,
            source_ref=source_ref,
            explains=explains,
        )
        if session is not None:
            return await self._store_proposal(session, row, actor)
        async with self._sessions() as own, own.begin():
            return await self._store_proposal(own, row, actor)

    async def _store_proposal(
        self, session: AsyncSession, row: AssetFactRow, actor: Actor
    ) -> FactView:
        taken = (
            (
                await session.execute(
                    select(AssetFactRow).where(
                        AssetFactRow.environment == row.environment,
                        AssetFactRow.subject_kind == row.subject_kind,
                        AssetFactRow.subject == row.subject,
                        AssetFactRow.status == FactStatus.PROPOSED.value,
                    )
                )
            )
            .scalars()
            .first()
        )
        if taken is not None:
            raise KnowledgeError(
                f"a proposal for {row.subject_kind} {row.subject!r} is already waiting "
                f"(fact {fact_ref(taken.id)}); accept or reject it first"
            )
        session.add(row)
        audit.record(
            session,
            actor=actor,
            action="fact.propose",
            outcome="ok",
            object_ref=f"asset_fact:{fact_ref(row.id)}",
            detail={
                "environment": row.environment,
                "subject_kind": row.subject_kind,
                "subject": row.subject,
                "role": row.role,
                "source_ref": row.source_ref,
                "explains_techniques": row.explains_techniques or [],
            },
        )
        await session.flush()
        return _view(row)

    @staticmethod
    def _require_human(actor: Actor, what: str) -> None:
        if actor.type != "human":
            raise KnowledgeError(f"only a human may {what} a proposed fact (got {actor})")

    async def _proposed(self, session: AsyncSession, environment: str, fact: str) -> AssetFactRow:
        row = await self._resolve(session, environment, fact)
        if row.status != FactStatus.PROPOSED:
            raise KnowledgeError(f"fact {fact_ref(row.id)} is {row.status}, not proposed")
        return row

    async def accept_fact(self, environment: str, fact: str, actor: Actor) -> FactView:
        """A human turns a proposal into an active fact: the author becomes the accepting
        human (``proposed_by`` stays) and the fact dates from now."""
        self._require_human(actor, "accept")
        async with self._sessions() as session, session.begin():
            row = await self._proposed(session, environment, fact)
            now = datetime.now(UTC)
            row.status = FactStatus.ACTIVE.value
            row.author_type, row.author_id = actor.type, actor.id
            row.decided_by, row.decided_at = str(actor), now
            row.created_at = now
            audit.record(
                session,
                actor=actor,
                action="fact.accept",
                outcome="ok",
                object_ref=f"asset_fact:{fact_ref(row.id)}",
                detail={
                    "environment": environment,
                    "subject_kind": row.subject_kind,
                    "subject": row.subject,
                    "proposed_by": row.proposed_by,
                    "source_ref": row.source_ref,
                },
            )
            return _view(row)

    async def reject_fact(self, environment: str, fact: str, actor: Actor, reason: str) -> FactView:
        """A human declines a proposal. The row stays, with who decided and why."""
        self._require_human(actor, "reject")
        reason = " ".join(reason.split())
        if not reason:
            raise KnowledgeError("a reason is required to reject a proposal")
        if len(reason) > MAX_REASON:
            raise KnowledgeError(f"the reason is longer than {MAX_REASON} characters")
        async with self._sessions() as session, session.begin():
            row = await self._proposed(session, environment, fact)
            row.status = FactStatus.REJECTED.value
            row.decided_by, row.decided_at = str(actor), datetime.now(UTC)
            row.decision_reason = reason
            audit.record(
                session,
                actor=actor,
                action="fact.reject",
                outcome="ok",
                object_ref=f"asset_fact:{fact_ref(row.id)}",
                detail={
                    "environment": environment,
                    "subject_kind": row.subject_kind,
                    "subject": row.subject,
                    "proposed_by": row.proposed_by,
                    "reason": reason,
                },
            )
            return _view(row)

    async def covered_subjects(self, environment: str) -> set[tuple[str, str]]:
        """(subject_kind, subject) that already have a fact: active, proposed, or rejected (a
        human said no, so it is not proposed again)."""
        async with self._sessions() as session:
            rows = (
                (
                    await session.execute(
                        select(AssetFactRow).where(
                            AssetFactRow.environment == environment,
                        )
                    )
                )
                .scalars()
                .all()
            )
        now = datetime.now(UTC)
        return {
            (r.subject_kind, r.subject)
            for r in rows
            if r.status != FactStatus.ACTIVE or _active(r, now)
        }

    async def revoke_fact(self, environment: str, fact: str, actor: Actor) -> FactView:
        """Revoke by 8-hex short id or full id. The row stays; who and when are recorded."""
        async with self._sessions() as session, session.begin():
            row = await self._resolve(session, environment, fact)
            if row.status != FactStatus.ACTIVE:
                raise KnowledgeError(
                    f"fact {fact_ref(row.id)} is {row.status}, not active "
                    "(decide a proposal with accept/reject)"
                )
            if row.revoked_at is not None:
                raise KnowledgeError(f"fact {fact_ref(row.id)} is already revoked")
            row.revoked_at = datetime.now(UTC)
            row.revoked_by = str(actor)
            audit.record(
                session,
                actor=actor,
                action="asset_fact.revoke",
                outcome="ok",
                object_ref=f"asset_fact:{fact_ref(row.id)}",
                detail={"environment": environment, "subject": row.subject, "role": row.role},
            )
            return _view(row)

    async def audit_import(
        self, environment: str, actor: Actor, *, source: str, imported: int, rejected: int
    ) -> None:
        async with self._sessions() as session, session.begin():
            audit.record(
                session,
                actor=actor,
                action="asset_fact.import",
                outcome="ok" if not rejected else "partial",
                object_ref=f"environment:{environment}",
                detail={"source": source, "imported": imported, "rejected": rejected},
            )

    async def _resolve(self, session: AsyncSession, environment: str, fact: str) -> AssetFactRow:
        ref = fact.strip().lower().replace("-", "")
        if not ref:
            raise KnowledgeError("empty fact id")
        rows = (
            (
                await session.execute(
                    select(AssetFactRow).where(AssetFactRow.environment == environment)
                )
            )
            .scalars()
            .all()
        )
        found = [r for r in rows if str(r.id).replace("-", "").startswith(ref)]
        if not found:
            raise KnowledgeError(f"no fact {fact!r} in environment {environment!r}")
        if len(found) > 1:
            raise KnowledgeError(f"fact id {fact!r} is ambiguous; use more characters")
        return found[0]

    async def get_fact(self, environment: str, fact: str) -> FactView:
        async with self._sessions() as session:
            return _view(await self._resolve(session, environment, fact))

    async def list_facts(
        self,
        environment: str,
        include_revoked: bool = False,
        status: str | None = None,
    ) -> list[FactView]:
        """Facts of an environment, newest first. Default (``status`` None or ``active``): active
        facts only, revoked ones when ``include_revoked``. ``proposed`` / ``rejected`` list those;
        ``all`` lists every row, revoked included."""
        wanted = status or FactStatus.ACTIVE.value
        if wanted not in {*(s.value for s in FactStatus), "all"}:
            raise KnowledgeError(f"unknown status {status!r}; use proposed, active, rejected, all")
        async with self._sessions() as session:
            stmt = (
                select(AssetFactRow)
                .where(AssetFactRow.environment == environment)
                .order_by(AssetFactRow.created_at.desc())
            )
            if wanted != "all":
                stmt = stmt.where(AssetFactRow.status == wanted)
            rows = (await session.execute(stmt)).scalars().all()
        keep_revoked = include_revoked or wanted == "all"
        return [_view(r) for r in rows if keep_revoked or r.revoked_at is None]

    async def active_explains(
        self, environment: str, refs: Iterable[str], at: datetime | None = None
    ) -> dict[str, list[str]]:
        """Of the facts named by ``refs``, the ones active now (accepted, not revoked, not
        expired), as ``ref -> explains_techniques``. A fact that is revoked, expired, proposed or
        rejected is absent, so it explains nothing (ADR-023)."""
        wanted = {r.strip().lower() for r in refs if r.strip()}
        if not wanted:
            return {}
        when = as_utc(at) if at else datetime.now(UTC)
        async with self._sessions() as session:
            rows = (
                (
                    await session.execute(
                        select(AssetFactRow).where(AssetFactRow.environment == environment)
                    )
                )
                .scalars()
                .all()
            )
        return {
            fact_ref(r.id): list(r.explains_techniques or [])
            for r in rows
            if fact_ref(r.id) in wanted and _active(r, when)
        }

    async def facts_by_refs(self, environment: str, refs: Iterable[str]) -> list[FactView]:
        """Facts by short id, revoked or expired ones included (a report shows what was known)."""
        wanted = {r.strip().lower() for r in refs if r.strip()}
        if not wanted:
            return []
        async with self._sessions() as session:
            rows = (
                (
                    await session.execute(
                        select(AssetFactRow).where(AssetFactRow.environment == environment)
                    )
                )
                .scalars()
                .all()
            )
        return [_view(r) for r in rows if fact_ref(r.id) in wanted]

    # ------------------------------------------------------------------ assets

    async def upsert_assets(
        self,
        environment: str,
        assets: Iterable[AssetInput],
        *,
        actor: Actor,
        origin: Origin = Origin.DISCOVERY,
        source: str = "",
    ) -> tuple[int, int]:
        """Create or refresh assets; returns (created, updated). One audit row per call."""
        merged: dict[tuple[str, str], AssetInput] = {}
        for item in assets:
            try:
                key = normalise_asset_key(item.kind, item.key)
            except SubjectError:
                continue
            slot = merged.setdefault((item.kind.value, key), item.model_copy(update={"key": key}))
            if slot is not item:
                slot.names = _merge_unique(slot.names, item.names, MAX_NAMES)
                slot.ips = _merge_unique(slot.ips, item.ips, MAX_NAMES)
                slot.seen_in = _merge_unique(slot.seen_in, item.seen_in, MAX_SEEN_IN)
                slot.os = slot.os or item.os
                slot.roles = _merge_unique(slot.roles, item.roles, MAX_NAMES)
        created = updated = 0
        now = datetime.now(UTC)
        async with self._sessions() as session, session.begin():
            existing: dict[tuple[str, str], AssetRow] = {}
            by_kind: dict[str, list[str]] = {}
            for kind, key in merged:
                by_kind.setdefault(kind, []).append(key)
            for kind, keys in by_kind.items():
                for i in range(0, len(keys), 500):
                    for row in (
                        (
                            await session.execute(
                                select(AssetRow).where(
                                    AssetRow.environment == environment,
                                    AssetRow.kind == kind,
                                    AssetRow.key.in_(keys[i : i + 500]),
                                )
                            )
                        )
                        .scalars()
                        .all()
                    ):
                        existing[(row.kind, row.key)] = row
            for (kind, key), item in merged.items():
                names = _clean_names(item.names)
                ips = [ip for i in item.ips if (ip := parse_ip(i))]
                current = existing.get((kind, key))
                if current is None:
                    session.add(
                        AssetRow(
                            environment=environment,
                            kind=kind,
                            key=key,
                            names=names[:MAX_NAMES],
                            ips=ips[:MAX_NAMES],
                            os=item.os,
                            first_seen=now,
                            last_seen=now,
                            seen_in=list(item.seen_in)[-MAX_SEEN_IN:],
                            roles=_merge_unique([], item.roles, MAX_NAMES),
                            origin=origin.value,
                            classification=self._classification,
                        )
                    )
                    created += 1
                    continue
                current.names = _merge_unique(current.names or [], names, MAX_NAMES)
                current.ips = _merge_unique(current.ips or [], ips, MAX_NAMES)
                current.seen_in = _merge_unique(current.seen_in or [], item.seen_in, MAX_SEEN_IN)
                current.os = item.os or current.os
                current.roles = _merge_unique(current.roles or [], item.roles, MAX_NAMES)
                current.last_seen = now
                updated += 1
            audit.record(
                session,
                actor=actor,
                action="asset.upsert",
                outcome="ok",
                object_ref=f"environment:{environment}",
                detail={
                    "origin": origin.value,
                    "source": source,
                    "created": created,
                    "updated": updated,
                },
            )
        return created, updated

    async def list_assets(
        self,
        environment: str,
        *,
        kind: str | None = None,
        contains: str | None = None,
        limit: int = 500,
    ) -> list[AssetView]:
        async with self._sessions() as session:
            stmt = select(AssetRow).where(AssetRow.environment == environment)
            if kind:
                stmt = stmt.where(AssetRow.kind == kind)
            rows = (
                (
                    await session.execute(
                        stmt.order_by(AssetRow.kind, AssetRow.key).limit(_ASSET_LOAD_CAP)
                    )
                )
                .scalars()
                .all()
            )
        needle = contains.strip().lower() if contains else ""
        views = [_asset_view(r) for r in rows]
        if needle:
            views = [
                v
                for v in views
                if needle in v.key.lower()
                or any(needle in str(x).lower() for x in (*v.names, *v.ips))
            ]
        return views[:limit]

    async def get_asset(self, environment: str, ref: str) -> AssetView | None:
        """Find an asset by its key, name or IP (host names are normalised first)."""
        ref = ref.strip()
        if not ref:
            return None
        ip = parse_ip(ref)
        key = ip or normalise_host(ref)
        async with self._sessions() as session:
            rows = (
                (
                    await session.execute(
                        select(AssetRow)
                        .where(AssetRow.environment == environment)
                        .limit(_ASSET_LOAD_CAP)
                    )
                )
                .scalars()
                .all()
            )
        for row in rows:
            if row.key == key:
                return _asset_view(row)
        for row in rows:
            names = {normalise_host(str(n)) for n in row.names or []}
            ips = {parse_ip(str(i)) for i in row.ips or []}
            if key in names or (ip is not None and ip in ips):
                return _asset_view(row)
        return None

    async def hosts_in_text(self, environment: str, text: str) -> list[HostMention]:
        """Host assets the text mentions: every address that belongs to a host asset (an address
        shared by several hosts yields one mention per host) and every domain controller named.
        Hosts mentioned by name only are not returned unless they are domain controllers."""
        async with self._sessions() as session:
            rows = (
                (
                    await session.execute(
                        select(AssetRow)
                        .where(
                            AssetRow.environment == environment,
                            AssetRow.kind == AssetKind.HOST.value,
                        )
                        .limit(_ASSET_LOAD_CAP)
                    )
                )
                .scalars()
                .all()
            )
        by_ip: dict[str, list[AssetRow]] = {}
        by_name: dict[str, list[AssetRow]] = {}
        for row in rows:
            for ip in {i for x in row.ips or [] if (i := parse_ip(str(x)))}:
                by_ip.setdefault(ip, []).append(row)
            for name in {row.key, *(normalise_host(str(n)) for n in row.names or [])}:
                by_name.setdefault(name, []).append(row)
        dc = Role.DOMAIN_CONTROLLER.value
        out: list[HostMention] = []
        named: set[str] = set()
        for entity in extract_entities(text, set(by_name)):
            if parse_ip(entity):
                out += [
                    HostMention(name=r.key, address=entity, domain_controller=dc in (r.roles or []))
                    for r in by_ip.get(entity, [])
                ]
            else:
                for r in by_name.get(normalise_host(entity), []):
                    if dc in (r.roles or []) and r.key not in named:
                        named.add(r.key)
                        out.append(HostMention(name=r.key, domain_controller=True))
        return out

    # ------------------------------------------------------------------ lookup

    async def _index(self, environment: str, at: datetime) -> _Index | None:
        async with self._sessions() as session:
            facts = [
                f
                for f in (
                    await session.execute(
                        select(AssetFactRow).where(AssetFactRow.environment == environment)
                    )
                )
                .scalars()
                .all()
                if _active(f, at)
            ]
            if not facts:
                return None
            assets = (
                (
                    await session.execute(
                        select(AssetRow)
                        .where(
                            AssetRow.environment == environment,
                            AssetRow.kind.in_([AssetKind.HOST.value, AssetKind.IP.value]),
                        )
                        .limit(_ASSET_LOAD_CAP)
                    )
                )
                .scalars()
                .all()
            )
        return _Index(facts, assets)

    async def facts_for(
        self, environment: str, entities: Iterable[str], at: datetime | None = None
    ) -> list[MatchedFact]:
        """Active facts that apply to any of ``entities``; most specific first, at most 8."""
        when = as_utc(at) if at else datetime.now(UTC)
        index = await self._index(environment, when)
        return index.match(entities) if index else []

    async def facts_in_text(
        self, environment: str, text: str, at: datetime | None = None
    ) -> list[MatchedFact]:
        """Facts for the entities mentioned in free text (IPs, and names we hold facts about)."""
        when = as_utc(at) if at else datetime.now(UTC)
        index = await self._index(environment, when)
        if index is None:
            return []
        return index.match(index.entities_in_text(text))


def _clean_names(names: Iterable[str]) -> list[str]:
    return list(dict.fromkeys(n.strip().lower() for n in names if n and n.strip()))
