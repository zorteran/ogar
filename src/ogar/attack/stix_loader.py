"""Load a local MITRE ATT&CK STIX 2.x bundle into the threat graph.

Pure JSON parsing, no network. The bundle is fetched once by
``scripts/fetch_offline_bundle.sh`` and carried into the isolated network.
"""

from __future__ import annotations

import json
import re
import uuid
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from ogar.audit import log as audit
from ogar.domain.models import Actor
from ogar.graphs import store
from ogar.graphs.kinds import GLOBAL_SCOPE, Graph, Props, Tactic, Technique, ThreatEntity

TECHNIQUE_ID_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")

_ENTITY_KIND = {
    "intrusion-set": "actor",
    "malware": "malware",
    "tool": "malware",
    "campaign": "campaign",
}
_EDGE_KIND = {
    "uses": "uses",
    "subtechnique-of": "subtechnique_of",
    "attributed-to": "attributed_to",
}


@dataclass
class LoadStats:
    techniques: int = 0
    actors: int = 0
    malware: int = 0
    campaigns: int = 0
    edges: int = 0
    skipped_relationships: int = 0


def _external_id(obj: dict[str, Any]) -> str | None:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
            return str(ref["external_id"])
    return None


def _flags(obj: dict[str, Any]) -> dict[str, bool]:
    return {
        "revoked": bool(obj.get("revoked", False)),
        "deprecated": bool(obj.get("x_mitre_deprecated", False)),
    }


def _technique_components(objects: list[dict[str, Any]]) -> dict[str, set[str]]:
    """technique STIX id -> data component names, via detection strategies and analytics.

    ATT&CK v18+ dropped ``x_mitre_data_sources`` from techniques: a detection strategy
    ``detects`` a technique, lists analytics, and each analytic references data components.
    """
    by_id = {o["id"]: o for o in objects if "id" in o}
    out: dict[str, set[str]] = {}
    for rel in objects:
        if rel.get("type") != "relationship" or rel.get("relationship_type") != "detects":
            continue
        strategy = by_id.get(rel.get("source_ref", ""), {})
        names = out.setdefault(rel.get("target_ref", ""), set())
        for analytic_ref in strategy.get("x_mitre_analytic_refs", []):
            for log in by_id.get(analytic_ref, {}).get("x_mitre_log_source_references", []):
                component = by_id.get(log.get("x_mitre_data_component_ref", ""), {})
                if component.get("name"):
                    names.add(component["name"])
    return out


def parse_bundle(
    bundle: dict[str, Any],
) -> tuple[dict[str, list[tuple[str, Props]]], list[tuple[str, str, str]]]:
    """Return ``({kind: [(stix_id, props)]}, [(src_stix, dst_stix, edge_kind)])``."""
    if bundle.get("type") != "bundle" or not isinstance(bundle.get("objects"), list):
        raise ValueError("not a STIX bundle")
    by_kind: dict[str, list[tuple[str, Props]]] = {
        "technique": [],
        "tactic": [],
        "actor": [],
        "malware": [],
        "campaign": [],
    }
    relationships: list[tuple[str, str, str]] = []
    components = _technique_components(bundle["objects"])
    for obj in bundle["objects"]:
        otype = obj.get("type")
        if otype == "attack-pattern":
            ext = _external_id(obj)
            if ext is None or not TECHNIQUE_ID_RE.match(ext):
                continue
            by_kind["technique"].append(
                (
                    obj["id"],
                    Technique(
                        technique_id=ext,
                        name=obj.get("name", ""),
                        stix_id=obj["id"],
                        tactics=[
                            p["phase_name"]
                            for p in obj.get("kill_chain_phases", [])
                            if p.get("kill_chain_name") == "mitre-attack"
                        ],
                        platforms=obj.get("x_mitre_platforms", []),
                        data_sources=obj.get("x_mitre_data_sources")
                        or sorted(components.get(obj["id"], ())),
                        summary=" ".join(str(obj.get("description", "")).split())[:300],
                        is_subtechnique=bool(obj.get("x_mitre_is_subtechnique", False)),
                        **_flags(obj),
                    ),
                )
            )
        elif otype == "x-mitre-tactic":
            ext = _external_id(obj)
            if ext and obj.get("x_mitre_shortname"):
                by_kind["tactic"].append(
                    (
                        obj["id"],
                        Tactic(
                            tactic_id=ext,
                            name=obj.get("name", ""),
                            shortname=obj["x_mitre_shortname"],
                        ),
                    )
                )
        elif otype in _ENTITY_KIND:
            ext = _external_id(obj)
            if ext is None:
                continue
            by_kind[_ENTITY_KIND[otype]].append(
                (
                    obj["id"],
                    ThreatEntity(
                        external_id=ext,
                        name=obj.get("name", ""),
                        stix_id=obj["id"],
                        aliases=obj.get("aliases") or obj.get("x_mitre_aliases") or [],
                        is_tool=otype == "tool",
                        **_flags(obj),
                    ),
                )
            )
        elif otype == "relationship":
            kind = _EDGE_KIND.get(obj.get("relationship_type", ""))
            if kind and not obj.get("revoked") and not obj.get("x_mitre_deprecated"):
                relationships.append((obj["source_ref"], obj["target_ref"], kind))
    return by_kind, relationships


async def load_bundle(
    session: AsyncSession, path: Path, *, classification: str, actor: Actor
) -> LoadStats:
    by_kind, relationships = parse_bundle(
        json.loads(path.read_text(encoding="utf-8"))  # noqa: ASYNC240 - one-off admin job
    )
    stats = LoadStats()
    stix_to_node: dict[str, uuid.UUID] = {}
    for kind, items in by_kind.items():
        ids = await store.upsert_nodes(
            session,
            graph=Graph.THREAT,
            scope=GLOBAL_SCOPE,
            kind=kind,
            items=[props for _, props in items],
            classification=classification,
            actor=actor,
        )
        for stix_id, props in items:
            stix_to_node[stix_id] = ids[props.dedup_key()]
    stats.techniques = len(by_kind["technique"])
    stats.actors = len(by_kind["actor"])
    stats.malware = len(by_kind["malware"])
    stats.campaigns = len(by_kind["campaign"])
    edges = set()
    for src, dst, kind in relationships:
        if src in stix_to_node and dst in stix_to_node:
            edges.add((stix_to_node[src], stix_to_node[dst], kind))
        else:
            stats.skipped_relationships += 1
    stats.edges = await store.upsert_edges(session, edges, actor=actor)
    audit.record(
        session,
        actor=actor,
        action="attack.load",
        outcome="ok",
        object_ref=path.name,
        detail=stats.__dict__.copy(),
    )
    return stats


class TechniqueStatus(StrEnum):
    VALID = "valid"
    REVOKED = "revoked"
    DEPRECATED = "deprecated"
    UNKNOWN = "unknown"
    MALFORMED = "malformed"


async def validate_technique_id(session: AsyncSession, technique_id: str) -> TechniqueStatus:
    """Anti-hallucination check: a technique ID is real only if the local bundle says so."""
    tid = technique_id.strip().upper()
    if not TECHNIQUE_ID_RE.match(tid):
        return TechniqueStatus.MALFORMED
    node = await store.find_node(
        session, graph=Graph.THREAT, scope=GLOBAL_SCOPE, kind="technique", dedup_key=tid
    )
    if node is None:
        return TechniqueStatus.UNKNOWN
    if node.props.get("revoked"):
        return TechniqueStatus.REVOKED
    if node.props.get("deprecated"):
        return TechniqueStatus.DEPRECATED
    return TechniqueStatus.VALID
