"""Read-time preview of an action request: what the approver is actually approving.

Everything here is computed from the stored artefacts and the stored params at the moment of
reading. Nothing is trusted from the requester's summary, and nothing is written. The files a
preview mentions are retrievable by sha256 through ``GET /api/artifacts/{sha256}``.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from typing import Any

from ogar.actuator import detections as actions
from ogar.db.models import ActionRequestRow
from ogar.evidence.store import EvidenceCorruptedError

EMULATION_RUN = "emulation.run"  # == ogar.emulation.service.EMULATION_RUN
#: cap of the rule text shown for a repository change
RULE_TEXT_MAX_BYTES = 20_000

BlobLoader = Callable[[str], bytes]


def _techniques(threat: Any) -> tuple[list[str], list[str]]:
    """Technique ids (parents and sub-techniques) and tactic names of a Kibana ``threat``."""
    ids: list[str] = []
    tactics: list[str] = []
    for block in threat if isinstance(threat, list) else []:
        if not isinstance(block, dict):
            continue
        tactic = block.get("tactic") or {}
        if tactic.get("name"):
            tactics.append(str(tactic["name"]))
        for tech in block.get("technique") or []:
            ids.append(str(tech.get("id")))
            ids.extend(str(sub.get("id")) for sub in tech.get("subtechnique") or [])
    return sorted(set(ids)), tactics


def _kibana(params: dict[str, Any], load: BlobLoader) -> dict[str, Any]:
    sha = str(params["rule_sha256"])
    rule = json.loads(load(sha))
    ids, tactics = _techniques(rule.get("threat"))
    threshold = rule.get("threshold")
    return {
        "space": params.get("space"),
        "source": params.get("source"),
        "artifact_sha256": sha,
        "rule_name": rule.get("name"),
        "description": rule.get("description"),
        "type": rule.get("type"),
        "language": rule.get("language"),
        "query": rule.get("query"),
        "index": rule.get("index") or [],
        "threshold": (
            {
                "field": threshold.get("field") or [],
                "value": threshold.get("value"),
                "cardinality": threshold.get("cardinality") or [],
            }
            if isinstance(threshold, dict)
            else None
        ),
        "severity": rule.get("severity"),
        "risk_score": rule.get("risk_score"),
        "enabled": bool(rule.get("enabled", False)),
        "techniques": ids,
        "tactics": tactics,
        "interval": rule.get("interval"),
        "from": rule.get("from"),
    }


def _repo(params: dict[str, Any], load: BlobLoader) -> dict[str, Any]:
    files: list[dict[str, Any]] = []
    rule_toml: str | None = None
    rule_path: str | None = None
    truncated = False
    for path, sha in sorted((params.get("files") or {}).items()):
        data = load(str(sha))
        files.append(
            {
                "path": path,
                "size": len(data),
                # computed from the stored bytes, not copied from the request
                "sha256": hashlib.sha256(data).hexdigest(),
            }
        )
        if rule_toml is None and path.endswith(".toml"):
            rule_path = path
            truncated = len(data) > RULE_TEXT_MAX_BYTES
            rule_toml = data[:RULE_TEXT_MAX_BYTES].decode("utf-8", errors="replace")
    return {
        "branch": params.get("branch"),
        "title": params.get("title"),
        "files": files,
        "rule_path": rule_path,
        "rule_toml": rule_toml,
        "rule_toml_truncated": truncated,
    }


def _emulation(params: dict[str, Any]) -> dict[str, Any]:
    cleanup = params.get("cleanup")
    skipped = params.get("skipped_cleanup")
    if cleanup:
        note = "the cleanup command runs after the test"
    elif skipped:
        note = "CLEANUP SKIPPED: the artefacts of this test stay on the host"
    else:
        note = "the test defines no cleanup command: nothing is cleaned up"
    return {
        "host": params.get("host"),
        "technique_id": params.get("technique_id"),
        "test_name": params.get("test_name"),
        "test_guid": params.get("test_guid"),
        "executor": params.get("executor"),
        "command": params.get("command"),
        "cleanup": cleanup or None,
        "cleanup_skipped": bool(skipped),
        "skipped_cleanup_command": skipped or None,
        "cleanup_note": note,
        "prerequisites": params.get("prerequisites") or [],
        "has_prerequisites": bool(params.get("prerequisites")),
        "fetches_remote": bool(params.get("fetches_remote")),
        "scenario": bool(params.get("scenario")),
    }


def build_preview(row: ActionRequestRow, load: BlobLoader) -> dict[str, Any] | None:
    """The preview of one action, or None for a kind that has none. A stored artefact that
    cannot be read yields ``{"error": ...}`` rather than failing the whole queue."""
    params = dict(row.params or {})
    try:
        if row.kind == actions.KIBANA_RULE:
            body = _kibana(params, load)
        elif row.kind in (actions.REPO_COMMIT, actions.GITLAB_MR):
            body = _repo(params, load)
        elif row.kind == EMULATION_RUN:
            body = _emulation(params)
        else:
            return None
    except (KeyError, ValueError, TypeError, OSError, EvidenceCorruptedError) as exc:
        return {"kind": row.kind, "error": f"preview unavailable: {type(exc).__name__}: {exc}"}
    return {"kind": row.kind, **body}
