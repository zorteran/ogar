"""One detection candidate as a reader needs it: rule text, Kibana rule, backtest, validation
and triage guide, assembled from the stored artefacts. Shared by the API and the CLI."""

from __future__ import annotations

import json
from typing import Any

from ogar.agents.deps import Deps
from ogar.db.models import GraphNodeRow
from ogar.evidence.store import EvidenceCorruptedError
from ogar.hunt.service import short

TEXT_MAX_BYTES = 512_000


def _text(deps: Deps, sha: str | None) -> str | None:
    if not sha:
        return None
    try:
        return deps.query.load_blob(sha)[:TEXT_MAX_BYTES].decode("utf-8", errors="replace")
    except (ValueError, OSError, EvidenceCorruptedError):
        return None


def candidate_detail(deps: Deps, node: GraphNodeRow) -> dict[str, Any]:
    """The candidate with its artefacts. ``files`` lists every stored artefact (path, size,
    sha256); each is retrievable at ``GET /api/artifacts/{sha256}``."""
    p = node.props
    refs: dict[str, str] = p.get("artifact_refs") or {}
    files = []
    for path, sha in sorted(refs.items()):
        try:
            size: int | None = len(deps.query.load_blob(sha))
        except (ValueError, OSError, EvidenceCorruptedError):
            size = None
        files.append({"path": path, "size": size, "sha256": sha})

    def first(prefix: str, suffixes: tuple[str, ...]) -> tuple[str | None, str | None]:
        for path in sorted(refs):
            if path.startswith(prefix) and path.endswith(suffixes):
                return path, _text(deps, refs[path])
        return None, None

    rule_path, rule_text = first("rules/", (".toml", ".rules"))
    if rule_path is None:
        rule_path, rule_text = first("sigma/", (".yml", ".yaml"))
    _, guide = first("triage/", (".md",))
    kibana_text = _text(deps, refs.get("kibana_rule.json"))
    try:
        kibana_rule = json.loads(kibana_text) if kibana_text else None
    except ValueError:
        kibana_rule = None
    return {
        "id": str(node.id),
        "ref": short(node.id),
        "mission_id": str(node.mission_id) if node.mission_id else None,
        "title": p.get("title"),
        "kind": p.get("kind"),
        "status": p.get("status"),
        "stage": p.get("stage"),
        "stage_history": p.get("stage_history") or {},
        "source": p.get("source"),
        "technique_ids": p.get("technique_ids") or [],
        "classification": node.classification,
        "rule_path": rule_path,
        "rule_text": rule_text,
        "rule_toml": rule_text if rule_path and rule_path.endswith(".toml") else None,
        "kibana_rule": kibana_rule,
        "backtest": p.get("backtest") or {},
        "validation": p.get("validation") or {},
        "triage_guide": guide,
        "files": files,
    }
