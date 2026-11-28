"""Turn a stored detection candidate into action requests (never into direct writes)."""

from __future__ import annotations

import uuid
from typing import Any

from ogar.actuator import detections as actions
from ogar.agents.deps import Deps
from ogar.db.models import ActionRequestRow, GraphNodeRow
from ogar.detection.artifacts import slugify
from ogar.domain.models import Actor, Operation
from ogar.hunt.service import short


class PublishError(Exception):
    """``code`` is machine-readable (the API returns it next to the text)."""

    def __init__(self, message: str, code: str = "publish_invalid") -> None:
        super().__init__(message)
        self.code = code


async def find_candidate(deps: Deps, mission_id: uuid.UUID, ref: str) -> GraphNodeRow:
    snapshot = await deps.hunt.snapshot(mission_id)
    ref = ref.lower().replace("-", "")
    matches = [c for c in snapshot.of("detection_candidate") if c.id.hex.startswith(ref)]
    if len(matches) != 1:
        known = ", ".join(short(c.id) for c in snapshot.of("detection_candidate")) or "(none)"
        raise PublishError(
            f"detection candidate {ref!r} not found; known: {known}", "candidate_not_found"
        )
    return matches[0]


def export_files(deps: Deps, candidate: GraphNodeRow) -> dict[str, bytes]:
    return {
        path: deps.query.load_blob(sha) for path, sha in candidate.props["artifact_refs"].items()
    }


def describe(candidate: GraphNodeRow, mission_id: uuid.UUID) -> str:
    """Merge-request description: what the rule is, how it was validated, what the backtest said."""
    p = candidate.props
    v, b = p["validation"], p["backtest"]
    lines = [
        f"Detection candidate `{short(candidate.id)}` from OGAR mission `{mission_id}`.",
        "",
        f"- Kind: {p['kind']}",
        f"- ATT&CK: {', '.join(p['technique_ids']) or 'n/a'}",
        "",
        "### Validation",
        *[f"- [x] {c}" for c in v.get("checks", [])],
        *[f"- [ ] skipped: {c}" for c in v.get("skipped", [])],
        "",
        "### Backtest",
        f"- Window: {b.get('window_from')} .. {b.get('window_to')}",
        f"- Hits: {b.get('total_hits')} total, {b.get('hits_on_finding_entities')} on the hunted "
        f"activity, {b.get('other_hits')} unrelated (FP ratio {b.get('fp_ratio')})",
        f"- Fires on attack: {b.get('fires_on_attack')}; quiet on baseline: {b.get('quiet_on_baseline')}",
        *[f"- Proposed exclusion: {e}" for e in b.get("proposed_exclusions", [])],
        *([f"- Note: {b['note']}"] if b.get("note") else []),
    ]
    return "\n".join(lines)


async def request_publication(
    deps: Deps,
    operation: Operation,
    mission_id: uuid.UUID,
    candidate_ref: str,
    *,
    actor: Actor,
    kibana_space: str | None = None,
) -> list[ActionRequestRow]:
    """Queue the repository change (GitLab MR if configured, else local git) and, optionally,
    a disabled Kibana rule. Everything waits for approval."""
    assert deps.actuator is not None
    candidate = await find_candidate(deps, mission_id, candidate_ref)
    p = candidate.props
    files = {k: v for k, v in p["artifact_refs"].items() if "/" in k}
    labels_cfg = deps.settings.detection.gitlab.lifecycle_labels
    params: dict[str, Any] = {
        "candidate": str(candidate.id),
        "files": files,
        "branch": f"ogar/{short(candidate.id)}-{slugify(p['title'])[:40]}",
        "title": f"feat(detection): {p['title']}",
        "description": describe(candidate, mission_id),
        "labels": [labels_cfg["build"]],
    }
    # everything the Kibana request needs is checked before anything is queued, so a refusal
    # leaves no half-published candidate (a repository request without its Kibana rule)
    source = ""
    where = ""
    if kibana_space is not None:
        if p["kind"] != "elastic" or "kibana_rule.json" not in p["artifact_refs"]:
            raise PublishError("only Elastic rules can be created in Kibana", "kibana_not_elastic")
        if kibana_space not in deps.settings.detection.kibana_spaces_allowlist:
            raise PublishError(
                f"Kibana space {kibana_space!r} is not on the allowlist "
                f"({deps.settings.detection.kibana_spaces_allowlist or 'empty'})",
                "kibana_space_not_allowed",
            )
        # the rule goes to the Kibana of the source it was written for, never to another one
        primary = deps.query.primary_of(operation)
        source = p.get("source") or primary
        try:
            kibana_url = deps.settings.source(source).siem.elastic.kibana_url
        except KeyError:
            kibana_url = None
        if not kibana_url:
            raise PublishError(
                f"source {source!r} has no Kibana configured (kibana_url): the rule cannot be "
                "created there, and it is not created in another source's Kibana",
                "kibana_not_configured",
            )
        where = f" (source {source})" if source != primary else ""
    kind = actions.GITLAB_MR if deps.settings.detection.gitlab.url else actions.REPO_COMMIT
    rows = [
        await deps.actuator.request(
            operation,
            kind=kind,
            summary=f"{'Merge request' if kind == actions.GITLAB_MR else 'Local rules-repo branch'}: "
            f"{p['title']} ({len(files)} files)",
            params=params,
            actor=actor,
            mission_id=mission_id,
        )
    ]
    if kibana_space is not None:
        rows.append(
            await deps.actuator.request(
                operation,
                kind=actions.KIBANA_RULE,
                summary=f"Create DISABLED rule '{p['title']}' in Kibana space "
                f"{kibana_space}{where}",
                params={
                    "space": kibana_space,
                    "source": source,
                    "rule_sha256": p["artifact_refs"]["kibana_rule.json"],
                },
                actor=actor,
                mission_id=mission_id,
            )
        )
    return rows


async def request_issue(
    deps: Deps,
    operation: Operation,
    mission_id: uuid.UUID,
    candidate_ref: str,
    *,
    actor: Actor,
    stage: str = "tuning",
    note: str = "",
) -> ActionRequestRow:
    """Queue a GitLab issue tracking lifecycle work on a candidate. Waits for approval."""
    assert deps.actuator is not None
    cfg = deps.settings.detection.gitlab
    if not cfg.url:
        raise PublishError("no GitLab is configured (detection.gitlab.url): issues need one")
    if stage not in cfg.lifecycle_labels:
        raise PublishError(f"unknown stage {stage!r}; one of {', '.join(cfg.lifecycle_labels)}")
    candidate = await find_candidate(deps, mission_id, candidate_ref)
    title = candidate.props["title"]
    body = describe(candidate, mission_id) + (f"\n\n### Note\n{note}" if note else "")
    return await deps.actuator.request(
        operation,
        kind=actions.GITLAB_ISSUE,
        summary=f"Issue ({stage}): {title}",
        params={
            "candidate": str(candidate.id),
            "title": f"[{stage}] {title}",
            "description": body,
            "labels": [cfg.lifecycle_labels[stage]],
        },
        actor=actor,
        mission_id=mission_id,
    )
