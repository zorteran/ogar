"""Coverage engine: technique x (host telemetry? network telemetry and which sensor? rule?
hunt? result). Pure computation over the three graphs - no LLM, no backend calls.
"""

from __future__ import annotations

import uuid
from typing import Any, Literal

from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ogar.db.models import GraphNodeRow, MissionRow
from ogar.domain.models import Operation
from ogar.graphs import store
from ogar.graphs.kinds import (
    GLOBAL_SCOPE,
    Graph,
    ThreatFocus,
    finding_match_key,
    technique_covered,
)
from ogar.knowledge.reviews import ReviewService

TelemetryClass = Literal["host", "network"]

#: ATT&CK data component -> (telemetry class, keywords a dataset name must contain; () = any
#: dataset of that class). Components not listed are not assessed (reported as "unassessed").
COMPONENTS: dict[str, tuple[TelemetryClass, tuple[str, ...]]] = {
    "Process Creation": ("host", ("process", "sysmon")),
    "Command Execution": ("host", ("process", "sysmon", "powershell")),
    "Process Metadata": ("host", ("process", "sysmon")),
    "Process Access": ("host", ("sysmon", "api")),
    "Process Modification": ("host", ("sysmon", "api")),
    "Process Termination": ("host", ("process", "sysmon")),
    "OS API Execution": ("host", ("api", "sysmon")),
    "Script Execution": ("host", ("powershell", "script")),
    "Module Load": ("host", ("library", "sysmon")),
    "Driver Load": ("host", ("driver", "sysmon")),
    "File Creation": ("host", ("file", "sysmon")),
    "File Modification": ("host", ("file", "sysmon")),
    "File Access": ("host", ("file",)),
    "File Deletion": ("host", ("file", "sysmon")),
    "File Metadata": ("host", ("file", "sysmon")),
    "Windows Registry Key Modification": ("host", ("registry", "sysmon")),
    "Windows Registry Key Creation": ("host", ("registry", "sysmon")),
    "Windows Registry Key Access": ("host", ("registry",)),
    "Logon Session Creation": ("host", ("security", "auth")),
    "Logon Session Metadata": ("host", ("security", "auth")),
    "User Account Authentication": ("host", ("security", "auth", "kerberos")),
    "Service Creation": ("host", ("security", "system", "sysmon")),
    "Scheduled Job Creation": ("host", ("security", "task", "sysmon")),
    "Network Traffic Flow": ("network", ("connection", "flow", "eve")),
    "Network Connection Creation": ("network", ("connection", "flow", "eve", "network")),
    "Network Traffic Content": ("network", ("http", "dns", "ssl", "tls", "eve", "smb", "files")),
    "Network Share Access": ("network", ("smb",)),
}
NETWORK_FAMILIES = ("zeek", "suricata")
#: best-result order of a technique across hunts (the hunt result is read-time, see
#: ``hunt_result_for``): only an analyst-rated finding makes a technique "confirmed"
VERDICT_ORDER = {
    "confirmed": 6,
    "supported_unreviewed": 5,
    "supported_dismissed": 4,
    "refuted": 3,
    "inconclusive": 2,
    "testing": 1,
    "open": 1,
}
SUPPORTED_STATES = ("confirmed", "supported_unreviewed", "supported_dismissed")


class Telemetry(BaseModel):
    required: bool = False
    available: bool = False
    datasets: list[str] = Field(default_factory=list)
    sensors: list[str] = Field(default_factory=list)
    missing_components: list[str] = Field(default_factory=list)


class CoverageRow(BaseModel):
    technique_id: str
    name: str
    tactics: list[str]
    host: Telemetry = Field(default_factory=Telemetry)
    network: Telemetry = Field(default_factory=Telemetry)
    unassessed_components: list[str] = Field(default_factory=list)
    rules: list[str] = Field(default_factory=list)
    detection_candidates: list[str] = Field(default_factory=list)
    hunts: list[str] = Field(default_factory=list)  # "<mission title>: <verdict>"
    #: confirmed | supported_unreviewed | supported_dismissed | refuted | inconclusive |
    #: testing | none
    result: str = "none"
    actors: list[str] = Field(default_factory=list)
    in_reports: int = 0
    in_focus: bool = False
    priority: float = 0.0
    gaps: list[str] = Field(default_factory=list)

    @property
    def telemetry_available(self) -> bool:
        return self.host.available or self.network.available

    @property
    def telemetry_score(self) -> int:
        needed = [t for t in (self.host, self.network) if t.required]
        if not needed:
            return 0
        have = sum(1 for t in needed if t.available)
        return 2 if have == len(needed) else (1 if have else 0)


async def get_focus(session: AsyncSession, operation_id: uuid.UUID) -> ThreatFocus:
    node = await store.find_node(
        session, graph=Graph.ENV, scope=str(operation_id), kind="threat_focus", dedup_key="focus"
    )
    return ThreatFocus.model_validate(node.props) if node else ThreatFocus()


async def compute(
    session: AsyncSession,
    operation: Operation,
    *,
    only_focus: bool = False,
    reviews: ReviewService | None = None,
) -> list[CoverageRow]:
    """Coverage rows. ``reviews`` supplies the analyst ratings of findings (the same lookup the
    API and reports use); without it nothing is rated, so no technique is ``confirmed``."""
    op_scope = str(operation.id)
    sources = [
        n.props
        for n in await store.nodes(session, graph=Graph.ENV, scope=op_scope, kind="data_source")
        if n.props.get("doc_count", 0) > 0
    ]
    sensors = await store.nodes(session, graph=Graph.ENV, scope=op_scope, kind="sensor")
    source_nodes = await store.nodes(session, graph=Graph.ENV, scope=op_scope, kind="data_source")
    sensor_by_id = {s.id: s.props["name"] for s in sensors}
    sensors_of: dict[str, set[str]] = {}
    for src, dst, kind in await store.edges_of(session, [n.id for n in source_nodes]):
        if kind == "observed_on" and dst in sensor_by_id:
            name = next((n.dedup_key for n in source_nodes if n.id == src), None)
            if name:
                sensors_of.setdefault(name, set()).add(sensor_by_id[dst])

    techniques = {
        n.id: n
        for n in await store.nodes(
            session, graph=Graph.THREAT, scope=GLOBAL_SCOPE, kind="technique"
        )
        if not n.props.get("revoked") and not n.props.get("deprecated")
    }
    focus = await get_focus(session, operation.id)
    actor_nodes = {
        n.id: n.props
        for n in await store.nodes(session, graph=Graph.THREAT, scope=GLOBAL_SCOPE, kind="actor")
    }
    focus_actor_ids = {i.upper() for i in focus.actor_ids}
    report_nodes = {
        n.id: n.props
        for n in await store.nodes(
            session, graph=Graph.THREAT, scope=GLOBAL_SCOPE, kind="cti_report"
        )
        if n.props["sha256"] in focus.report_ids
    }

    # threat edges: which focus actors use a technique, which focus reports mention it
    actors_using: dict[uuid.UUID, set[str]] = {}
    reports_on: dict[uuid.UUID, int] = {}
    threat_edges = await store.edges_of(session, list(actor_nodes) + list(report_nodes))
    for src, dst, kind in threat_edges:
        if (
            kind == "uses"
            and src in actor_nodes
            and dst in techniques
            and actor_nodes[src]["external_id"].upper() in focus_actor_ids
        ):
            actors_using.setdefault(dst, set()).add(actor_nodes[src]["name"])
        if kind == "reported_in" and dst in report_nodes and src in techniques:
            reports_on[src] = reports_on.get(src, 0) + 1

    # rules and candidates per technique
    rule_nodes = await store.nodes(session, graph=Graph.ENV, scope=op_scope, kind="existing_rule")
    rules_for: dict[str, list[str]] = {}
    for rule in rule_nodes:
        for tid in rule.props.get("technique_ids", []):
            if rule.props.get("enabled", False):
                rules_for.setdefault(tid.upper(), []).append(rule.props["name"])

    # hunts: hypotheses of this operation's missions, by technique id
    missions = {
        m.id: m
        for m in (
            await session.execute(select(MissionRow).where(MissionRow.operation_id == operation.id))
        ).scalars()
    }
    hunts_for: dict[str, list[tuple[str, str]]] = {}
    candidates_for: dict[str, list[str]] = {}
    if missions:
        hunt_nodes = (
            (
                await session.execute(
                    select(GraphNodeRow).where(
                        GraphNodeRow.graph == Graph.HUNT.value,
                        GraphNodeRow.mission_id.in_(list(missions)),
                        GraphNodeRow.kind.in_(["hypothesis", "detection_candidate"]),
                    )
                )
            )
            .scalars()
            .all()
        )
        # findings of each hypothesis: finding --supports--> hypothesis
        hyp_ids = [n.id for n in hunt_nodes if n.kind == "hypothesis"]
        supporting: dict[uuid.UUID, list[uuid.UUID]] = {}
        for src, dst, kind in await store.edges_of(session, hyp_ids):
            if kind == "supports" and dst in hyp_ids:
                supporting.setdefault(dst, []).append(src)
        finding_ids = {f for fs in supporting.values() for f in fs}
        finding_techs: dict[uuid.UUID, list[str]] = {}
        finding_keys: dict[uuid.UUID, str] = {}
        if finding_ids:
            for f in (
                (
                    await session.execute(
                        select(GraphNodeRow).where(
                            GraphNodeRow.id.in_(finding_ids), GraphNodeRow.kind == "finding"
                        )
                    )
                )
                .scalars()
                .all()
            ):
                finding_techs[f.id] = [str(t) for t in f.props.get("technique_ids", [])]
                finding_keys[f.id] = finding_match_key(f.props)
        rated: dict[str, str] = {}
        if reviews is not None and finding_keys:
            rated = {
                key: view.verdict
                for key, view in (
                    await reviews.reviews_for(operation.environment, set(finding_keys.values()))
                ).items()
            }
        for node in hunt_nodes:
            for tid in node.props.get("technique_ids", []):
                if node.kind == "hypothesis" and node.mission_id in missions:
                    status = hunt_result_for(
                        tid,
                        node.props.get("technique_ids", []),
                        node.props["status"],
                        [
                            (finding_techs[f], rated.get(finding_keys[f]))
                            for f in supporting.get(node.id, [])
                            if f in finding_techs
                        ],
                    )
                    hunts_for.setdefault(tid.upper(), []).append(
                        (missions[node.mission_id].title, status)
                    )
                elif node.kind == "detection_candidate":
                    candidates_for.setdefault(tid.upper(), []).append(node.props["title"])

    focus_tids = {t.upper() for t in focus.technique_ids}
    rows: list[CoverageRow] = []
    for node in techniques.values():
        p = node.props
        tid = p["technique_id"]
        row = CoverageRow(technique_id=tid, name=p["name"], tactics=p.get("tactics", []))
        for component in p.get("data_sources", []):
            spec = COMPONENTS.get(component)
            if spec is None:
                row.unassessed_components.append(component)
                continue
            cls, keywords = spec
            tele = row.host if cls == "host" else row.network
            tele.required = True
            matched = [
                s["dataset"]
                for s in sources
                if (
                    (
                        cls == "network"
                        and (s["family"] in NETWORK_FAMILIES or "network" in s["dataset"])
                    )
                    or (cls == "host" and s["family"] == "endpoint")
                )
                and (not keywords or any(k in s["dataset"].lower() for k in keywords))
            ]
            if matched:
                tele.available = True
                tele.datasets = sorted(set(tele.datasets) | set(matched))
            else:
                tele.missing_components.append(component)
        row.network.sensors = sorted(
            {s for d in row.network.datasets for s in sensors_of.get(d, ())}
        )
        parent = tid.split(".")[0]
        row.rules = sorted(
            set(rules_for.get(tid, []) + (rules_for.get(parent, []) if parent != tid else []))
        )
        row.detection_candidates = sorted(set(candidates_for.get(tid, [])))
        hunts = hunts_for.get(tid, [])
        row.hunts = [f"{title}: {status}" for title, status in hunts]
        if hunts:
            row.result = max((s for _, s in hunts), key=lambda s: VERDICT_ORDER.get(s, 0))
            if row.result == "open":
                row.result = "testing"
        row.actors = sorted(actors_using.get(node.id, ()))
        row.in_reports = reports_on.get(node.id, 0)
        row.in_focus = bool(row.actors or row.in_reports or tid in focus_tids)
        if row.host.required and not row.host.available:
            row.gaps.append("no host telemetry: " + ", ".join(row.host.missing_components))
        if row.network.required and not row.network.available:
            row.gaps.append("no network telemetry: " + ", ".join(row.network.missing_components))
        if not row.rules and not row.detection_candidates:
            row.gaps.append("no detection rule")
        if not hunts:
            row.gaps.append("never hunted")
        row.priority = _priority(row)
        rows.append(row)
    rows.sort(key=lambda r: (-r.priority, r.technique_id))
    return [r for r in rows if r.in_focus] if only_focus else rows


def technique_family(tid: str) -> str:
    return tid.strip().upper().split(".", 1)[0]


def hunt_status_for(
    tid: str,
    technique_ids: list[str],
    status: str,
    finding_techniques: list[list[str]],
) -> str:
    """The status a hunt contributes to ONE technique of its hypothesis.

    A ``supported`` hypothesis with several technique families credits a technique only when
    a finding of that hypothesis carries it (equal, a sub-technique or the parent); otherwise
    the hunt looked but nothing evidences it: ``inconclusive``. A single-family hypothesis
    keeps crediting its techniques even when its findings carry no technique ids. Every other
    status applies to all techniques of the hypothesis unchanged."""
    if status != "supported" or len({technique_family(t) for t in technique_ids}) <= 1:
        return status
    for found in finding_techniques:
        if any(technique_covered(tid, [f]) or technique_covered(f, [tid]) for f in found):
            return "supported"
    return "inconclusive"


def hunt_result_for(
    tid: str,
    technique_ids: list[str],
    status: str,
    findings: list[tuple[list[str], str | None]],
) -> str:
    """What a hunt contributes to ONE technique of its hypothesis, as the analyst sees it.

    ``findings`` are the hypothesis' findings as (technique ids, analyst verdict or ``None``).
    The multi-family rule of ``hunt_status_for`` decides whether a ``supported`` hypothesis
    credits the technique at all; then the findings carrying it (equal, sub-technique or
    parent; a finding without technique ids of a single-family hypothesis counts too) are read:
    ``confirmed`` when an analyst rated one ``confirmed``; ``supported_unreviewed`` while one
    is not rated yet (or none carries it); ``supported_dismissed`` when every one was rated
    ``false_positive`` or ``benign``. Any other status is passed through unchanged."""
    base = hunt_status_for(tid, technique_ids, status, [techs for techs, _ in findings])
    if base != "supported":
        return base
    single = len({technique_family(t) for t in technique_ids}) <= 1
    carrying = [
        verdict
        for techs, verdict in findings
        if (single and not techs)
        or any(technique_covered(tid, [f]) or technique_covered(f, [tid]) for f in techs)
    ]
    if "confirmed" in carrying:
        return "confirmed"
    if carrying and all(v in ("false_positive", "benign") for v in carrying):
        return "supported_dismissed"
    return "supported_unreviewed"


def _priority(row: CoverageRow) -> float:
    """relevance x missing coverage x ability to hunt it now (key terrain joins in stage 5)."""
    relevance = len(row.actors) + 2 * row.in_reports + (1 if row.in_focus else 0)
    if relevance == 0:
        return 0.0
    uncovered = (1.0 if not (row.rules or row.detection_candidates) else 0.4) * (
        1.0 if row.result in ("none", "testing") else 0.3
    )
    huntable = 1.0 if row.telemetry_available else 0.25
    return round(relevance * uncovered * huntable, 2)


# ------------------------------------------------------------------ ATT&CK Navigator


def _layer(
    name: str, description: str, techniques: list[dict[str, Any]], legend: list[tuple[str, str]]
) -> dict[str, Any]:
    return {
        "name": name,
        "versions": {"attack": "17", "navigator": "5.1.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": description,
        "techniques": techniques,
        "legendItems": [{"label": label, "color": color} for label, color in legend],
        "showTacticRowBackground": False,
        "selectTechniquesAcrossTactics": True,
    }


def navigator_layers(rows: list[CoverageRow], operation_name: str) -> dict[str, dict[str, Any]]:
    """Four layers: telemetry, rules, hunts, gaps (focus techniques that are not covered)."""
    tele_colors = {0: "#d9534f", 1: "#f0ad4e", 2: "#5cb85c"}
    hunt_colors = {
        "confirmed": "#d9534f", "supported_unreviewed": "#e8833a", "supported_dismissed": "#8e8e93",
        "refuted": "#5cb85c", "inconclusive": "#f0ad4e", "testing": "#5bc0de",
    }  # fmt: skip
    hunt_labels = {
        "confirmed": "confirmed (analyst-rated finding)",
        "supported_unreviewed": "supported, awaiting review",
        "supported_dismissed": "supported, findings dismissed",
        "refuted": "refuted", "inconclusive": "inconclusive", "testing": "testing",
    }  # fmt: skip
    telemetry = [
        {
            "techniqueID": r.technique_id,
            "score": r.telemetry_score,
            "color": tele_colors[r.telemetry_score],
            "comment": "; ".join(
                filter(
                    None,
                    [
                        f"host: {', '.join(r.host.datasets)}" if r.host.datasets else "",
                        f"network: {', '.join(r.network.datasets)} via {', '.join(r.network.sensors) or 'unknown sensor'}"
                        if r.network.datasets
                        else "",
                        "; ".join(g for g in r.gaps if "telemetry" in g),
                    ],
                )
            ),
        }
        for r in rows
        if r.host.required or r.network.required
    ]
    rules = [
        {
            "techniqueID": r.technique_id,
            "score": len(r.rules) + len(r.detection_candidates),
            "color": "#5cb85c" if r.rules else "#5bc0de",
            "comment": "; ".join(r.rules + [f"candidate: {c}" for c in r.detection_candidates]),
        }
        for r in rows
        if r.rules or r.detection_candidates
    ]
    hunts = [
        {
            "techniqueID": r.technique_id,
            "score": VERDICT_ORDER.get(r.result, 0),
            "color": hunt_colors.get(r.result, "#cccccc"),
            "comment": "; ".join(r.hunts),
        }
        for r in rows
        if r.hunts
    ]
    gaps = [
        {
            "techniqueID": r.technique_id,
            "score": r.priority,
            "color": "#d9534f" if not r.telemetry_available else "#f0ad4e",
            "comment": "; ".join(r.gaps)
            + (f" | actors: {', '.join(r.actors)}" if r.actors else ""),
        }
        for r in rows
        if r.in_focus and r.gaps
    ]
    legend_t = [
        ("no telemetry", "#d9534f"),
        ("partial", "#f0ad4e"),
        ("telemetry present", "#5cb85c"),
    ]
    return {
        "telemetry": _layer(f"{operation_name} - telemetry", "Do we have the data to see it?", telemetry, legend_t),
        "rules": _layer(f"{operation_name} - rules", "Enabled rules and OGAR candidates", rules,
                        [("enabled rule", "#5cb85c"), ("candidate only", "#5bc0de")]),
        "hunts": _layer(f"{operation_name} - hunts", "Hunt verdicts", hunts,
                        [(hunt_labels[k], v) for k, v in hunt_colors.items()]),
        "gaps": _layer(f"{operation_name} - gaps", "Relevant techniques lacking telemetry, rule or hunt", gaps,
                       [("no telemetry", "#d9534f"), ("telemetry but no rule/hunt", "#f0ad4e")]),
    }  # fmt: skip


class ProposedMission(BaseModel):
    technique_id: str
    priority: float
    title: str
    input_text: str
    rationale: str


def propose_missions(rows: list[CoverageRow], limit: int = 10) -> list[ProposedMission]:
    """Missions from coverage gaps, highest priority first. Deterministic."""
    out: list[ProposedMission] = []
    for row in rows:
        if not row.in_focus or row.priority <= 0 or row.result in (*SUPPORTED_STATES, "refuted"):
            continue
        datasets = row.host.datasets + row.network.datasets
        relevance = []
        if row.actors:
            relevance.append("used by " + ", ".join(row.actors[:4]))
        if row.in_reports:
            relevance.append(f"named in {row.in_reports} CTI report(s) in focus")
        if not relevance:
            relevance.append("listed in the operation's threat focus")
        why = [*relevance, "; ".join(row.gaps)]
        text = (
            f"Hunt for {row.technique_id} ({row.name}). Relevant because: {'; '.join(relevance)}. "
            + (
                f"Telemetry that can show it: {', '.join(datasets)}."
                if datasets
                else "No suitable telemetry was discovered - establish whether it can be seen at all."
            )
        )
        out.append(
            ProposedMission(
                technique_id=row.technique_id,
                priority=row.priority,
                title=f"{row.technique_id} {row.name}",
                input_text=text,
                rationale=" | ".join(why),
            )
        )
        if len(out) >= limit:
            break
    return out
