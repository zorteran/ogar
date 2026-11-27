"""Render selected playbooks as compact text for a worker's user prompt.

Every query block is checked against what exists for this worker (dataset available, fields in
the source's field caps); a block that cannot run here is dropped and the text says so. Over the
size cap the lowest-ranked playbook is dropped whole, text is never cut."""

from __future__ import annotations

import json
import re
from collections.abc import Collection, Iterable, Mapping

from ogar.playbooks.models import Playbook, QueryPart, TextPart

MAX_TOTAL_CHARS = 4500


def block_problem(
    part: QueryPart, datasets: Collection[str], fields_by_dataset: Mapping[str, Collection[str]]
) -> str | None:
    """Why this query cannot run for the worker (None = it can)."""
    args = part.args
    dataset = args.dataset.lower()
    if dataset not in {d.lower() for d in datasets}:
        return f"dataset {args.dataset} is not available here"
    known = {f.lower() for f in fields_by_dataset.get(dataset, ())}
    used = [f.field for f in args.filters] + list(args.group_by) + list(args.show)
    for name in dict.fromkeys(used):
        if name.lower() not in known:
            return f"field {name} is not present here"
    return None


def render_playbook(
    pb: Playbook, datasets: Collection[str], fields_by_dataset: Mapping[str, Collection[str]]
) -> str:
    out: list[str] = []
    for part in pb.parts:
        if isinstance(part, TextPart):
            out.append(part.text)
        else:
            problem = block_problem(part, datasets, fields_by_dataset)
            out.append(
                f"(query omitted: {problem})"
                if problem
                else "find_events " + json.dumps(part.raw, ensure_ascii=False)
            )
    body = re.sub(r"\n{3,}", "\n\n", "".join(out)).strip()
    header = (
        f"PLAYBOOK {pb.name} ({', '.join(pb.techniques)}) - analyst-written guidance; "
        "the data decides, not this text:"
    )
    return f"{header}\n{body}"


def render_playbooks(
    playbooks: Iterable[Playbook],
    datasets: Collection[str],
    fields_by_dataset: Mapping[str, Collection[str]],
    *,
    max_chars: int = MAX_TOTAL_CHARS,
) -> tuple[str, list[Playbook]]:
    """The prompt block and the playbooks that made it in (ranked order; the first that does
    not fit, and everything after it, is dropped)."""
    texts: list[str] = []
    used: list[Playbook] = []
    total = 0
    for pb in playbooks:
        text = render_playbook(pb, datasets, fields_by_dataset)
        cost = len(text) + (2 if texts else 0)
        if total + cost > max_chars:
            break
        texts.append(text)
        used.append(pb)
        total += cost
    return "\n\n".join(texts), used
