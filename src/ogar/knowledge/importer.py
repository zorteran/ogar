"""CSV import of analyst facts: ``subject,role,note[,expected,until]``."""

from __future__ import annotations

import csv
from dataclasses import dataclass, field
from pathlib import Path

from ogar.domain.models import Actor
from ogar.knowledge.service import KnowledgeError, KnowledgeService

_REQUIRED = ("subject", "role", "note")


@dataclass
class ImportReport:
    imported: int = 0
    errors: list[tuple[int, str]] = field(default_factory=list)  # (line number, message)


async def import_facts_csv(
    knowledge: KnowledgeService, environment: str, path: Path, actor: Actor
) -> ImportReport:
    """Import every valid row (each one audited); report invalid rows by line number."""
    report = ImportReport()
    with path.open(newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle)
        header = [(h or "").strip().lower() for h in (reader.fieldnames or [])]
        missing = [c for c in _REQUIRED if c not in header]
        if missing:
            raise KnowledgeError(f"missing column(s): {', '.join(missing)} (found: {header})")
        reader.fieldnames = header
        for row in reader:
            line = reader.line_num
            get = {k: (v or "").strip() for k, v in row.items() if k}
            try:
                await knowledge.add_fact(
                    environment,
                    subject=get["subject"],
                    role=get["role"].lower(),
                    statement=get["note"],
                    actor=actor,
                    expected=get.get("expected") or None,
                    valid_until=get.get("until") or None,
                )
            except KnowledgeError as exc:
                report.errors.append((line, str(exc)))
            else:
                report.imported += 1
    await knowledge.audit_import(
        environment, actor, source=path.name, imported=report.imported, rejected=len(report.errors)
    )
    return report
