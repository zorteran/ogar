"""Reading the evidence a hunt node cites, for the data of an observation and for the check of
what a model's text claims (numbers, times, causal wording).

The hunt service owns the rules (when to challenge, what to store); this module owns the
mechanics: load the stored result, derive its data, build the allowed set of a node or of a
union of nodes, and word the challenge a model gets.
"""

from __future__ import annotations

import logging
import uuid
from collections.abc import Awaitable, Callable, Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from ogar.backends.base import Column
from ogar.db.models import GraphNodeRow, MissionRow, OperationRow, QueryLedgerRow
from ogar.evidence.claims import (
    AllowedSet,
    causal_markers,
    load_result_payload,
    unsupported,
)
from ogar.evidence.data import (
    ObservationData,
    add_data,
    allowed_from_result,
    collect_addresses,
    derive_data,
    minimal_data,
)
from ogar.evidence.store import EvidenceStore
from ogar.graphs import store

log = logging.getLogger("ogar.hunt.evidence")

#: (environment, text) -> host mentions found in the text; ``KnowledgeService.hosts_in_text``
HostsLookup = Callable[[str, str], Awaitable[Sequence[Any]]]
#: DATA lines quoted in a challenge about a text that cites several observations
_CHALLENGE_DATA_LINES = 3


@dataclass
class ClaimReport:
    """What is wrong with a text, by code."""

    unsupported: list[str] = field(default_factory=list)
    causal: list[str] = field(default_factory=list)
    #: DATA lines of the evidence the text was compared with (quoted in the challenge)
    data_lines: list[str] = field(default_factory=list)

    def challenge(self, *, link_argument: str | None = None) -> str | None:
        """The one-time message for the model, or ``None`` when there is nothing to say.
        ``link_argument`` names the tool argument that can carry a causal link (``None`` when
        the unlinked claim is not part of this challenge)."""
        parts = []
        if self.unsupported:
            parts.append(
                f"these numbers/times are not in the result: {', '.join(self.unsupported)} - "
                "use only values from DATA, or drop them."
            )
        if self.causal and link_argument:
            parts.append(
                f"this text claims a causal link or a successful compromise "
                f"({', '.join(self.causal[:4])}). Name the observation that shows the link "
                f"(argument {link_argument}), or rewrite it as a sequence in time "
                "('followed by')."
            )
        if not parts:
            return None
        lines = [line for line in self.data_lines[:_CHALLENGE_DATA_LINES] if line]
        return " ".join(parts) + "".join(f"\n{line}" for line in lines)


class ClaimChecker:
    """Loads results and compares texts with them. Without an evidence store (a service built
    for a test of something else) it derives no data and finds nothing to challenge."""

    def __init__(self) -> None:
        self._store: EvidenceStore | None = None
        self._hosts: HostsLookup | None = None

    def attach(self, evidence: EvidenceStore, hosts: HostsLookup | None) -> None:
        self._store = evidence
        self._hosts = hosts

    @property
    def active(self) -> bool:
        return self._store is not None

    # ---------------------------------------------------------------- one result

    def _read(
        self, ledger: QueryLedgerRow
    ) -> tuple[list[tuple[str, str]], list[list[Any]], bool, str | None] | None:
        if self._store is None or not ledger.evidence_ref:
            return None
        try:
            return load_result_payload(self._store.get(ledger.evidence_ref))
        except Exception:
            log.warning("evidence %s could not be read back", ledger.evidence_ref, exc_info=True)
            return None

    async def _address_map(
        self, session: AsyncSession, mission: MissionRow, addresses: list[str]
    ) -> dict[str, str]:
        if self._hosts is None or not addresses:
            return {}
        try:
            op = await session.get(OperationRow, mission.operation_id)
            if op is None:
                return {}
            mentions = await self._hosts(op.environment, " ".join(addresses))
        except Exception:
            log.warning("address lookup for observation data failed", exc_info=True)
            return {}
        out: dict[str, str] = {}
        for m in mentions:
            if getattr(m, "address", None):
                out.setdefault(m.address, m.name)
        return out

    @staticmethod
    def _query_context(ledger: QueryLedgerRow, allowed: AllowedSet) -> None:
        allowed.add_text(ledger.query_text)
        for stamp in (ledger.time_from, ledger.time_to):
            if stamp is not None:
                allowed.add_stamp(
                    stamp if stamp.tzinfo else stamp.replace(tzinfo=UTC), components=False
                )

    async def derive(
        self,
        session: AsyncSession,
        mission: MissionRow,
        ledger: QueryLedgerRow,
        *,
        analytic: Sequence[str] = (),
    ) -> tuple[ObservationData, AllowedSet | None]:
        """The data of the result a ledger row holds, and the numbers/times it allows.

        ``analytic`` are the lines of an analytic tool's own structured result for this ledger
        row (beacon pairs, DNS domains): derived values that are not cells of the stored rows."""
        warnings = list(ledger.warnings or [])
        missing = any("dropped" in w.lower() or "skipped" in w.lower() for w in warnings)
        loaded = self._read(ledger)
        if loaded is None:
            data = minimal_data(
                ledger.hit_count, warnings=warnings, rows_may_be_missing=missing, analytic=analytic
            )
            return data, None
        columns, rows, truncated, raw = loaded
        if raw is not None:
            data = minimal_data(
                ledger.hit_count, warnings=warnings, rows_may_be_missing=missing, analytic=analytic
            )
        else:
            address_map = await self._address_map(
                session, mission, collect_addresses([n for n, _ in columns], rows)
            )
            data = derive_data(
                [Column(name=n, type=t) for n, t in columns],
                rows,
                truncated=truncated,
                warnings=warnings,
                rows_may_be_missing=missing,
                address_map=address_map,
                analytic=analytic,
            )
        allowed = allowed_from_result(rows, data, raw_text=raw)
        for line in analytic:
            allowed.add_text(line)
        self._query_context(ledger, allowed)
        return data, allowed

    # ---------------------------------------------------------------- sets of observations

    async def context_texts(self, session: AsyncSession, intent_id: str) -> list[str]:
        """Intent description and hypothesis statement: numbers the analyst or planner named."""
        out: list[str] = []
        try:
            intent = await store.get_node(session, uuid.UUID(intent_id))
        except ValueError:
            return out
        if intent is None:
            return out
        out.append(str(intent.props.get("description", "")))
        hyp_id = intent.props.get("hypothesis_id")
        if hyp_id:
            hyp = await store.get_node(session, uuid.UUID(hyp_id))
            if hyp is not None:
                out.append(str(hyp.props.get("statement", "")))
        return out

    async def allowed_for(
        self,
        session: AsyncSession,
        mission: MissionRow,
        observations: Iterable[GraphNodeRow],
        extra_texts: Iterable[str] = (),
    ) -> tuple[AllowedSet | None, list[str]]:
        """The union of what the stored observations' results allow (plus intent/hypothesis
        texts and ``extra_texts``), and their DATA lines. ``None`` when there is nothing to
        compare with (no evidence store, or a result that cannot be read back): a text is then
        not checked rather than wrongly challenged."""
        observations = list(observations)
        if not self.active or not observations:
            return None, []
        allowed = AllowedSet()
        lines: list[str] = []
        seen_ledgers: set[str] = set()
        seen_intents: set[str] = set()
        for text in extra_texts:
            allowed.add_text(text)
        for obs in observations:
            props = obs.props
            if line := props.get("data_line"):
                lines.append(f"{line}")
            intent_id = str(props.get("intent_id", ""))
            if intent_id and intent_id not in seen_intents:
                seen_intents.add(intent_id)
                for text in await self.context_texts(session, intent_id):
                    allowed.add_text(text)
            ledger_id = str(props.get("ledger_id", ""))
            if ledger_id in seen_ledgers:
                continue
            seen_ledgers.add(ledger_id)
            if props.get("data"):
                add_data(allowed, ObservationData.model_validate(props["data"]))
            try:
                ledger = await session.get(QueryLedgerRow, uuid.UUID(ledger_id))
            except ValueError:
                ledger = None
            if ledger is None:
                return None, lines
            loaded = self._read(ledger)
            if loaded is None:
                return None, lines
            _, rows, _, raw = loaded
            allowed.add_rows(rows)
            if raw is not None:
                allowed.add_raw(raw)
            self._query_context(ledger, allowed)
        return allowed, lines

    def check(self, text: str, allowed: AllowedSet | None, *, causal: bool = False) -> ClaimReport:
        """Compare ``text`` with ``allowed``; ``None`` (no evidence available) finds nothing
        unsupported. ``causal`` also looks for causal / outcome wording."""
        report = ClaimReport()
        if allowed is not None:
            report.unsupported = unsupported(text, allowed)
        if causal:
            report.causal = causal_markers(text)
        return report
