"""Build ``asset`` rows from what discovery put into an operation's environment graph."""

from __future__ import annotations

from typing import Any

from ogar.db.session import SessionFactory
from ogar.dco.inventory import find_inventory
from ogar.domain.models import SYSTEM, Actor, Operation
from ogar.graphs import store
from ogar.graphs.kinds import Graph, normalise_host
from ogar.knowledge.models import AssetInput, AssetKind, Origin, Role
from ogar.knowledge.service import KnowledgeService
from ogar.knowledge.subjects import parse_ip


def _host_or_ip(value: str, seen_in: dict[str, Any]) -> AssetInput | None:
    value = str(value).strip()
    if not value:
        return None
    ip = parse_ip(value)
    if ip:
        return AssetInput(kind=AssetKind.IP, key=ip, ips=[ip], seen_in=[seen_in])
    return AssetInput(kind=AssetKind.HOST, key=value, names=[value], seen_in=[seen_in])


async def collect_assets(sessions: SessionFactory, operation: Operation) -> list[AssetInput]:
    scope = str(operation.id)
    out: list[AssetInput] = []
    async with sessions() as session:
        nodes = {
            kind: await store.nodes(session, graph=Graph.ENV, scope=scope, kind=kind)
            for kind in (
                "data_source",
                "sensor",
                "key_terrain",
                "host_addresses",
            )
        }
        found = await find_inventory(session, scope)
        nodes["host_inventory"] = [] if found is None else [found.node]
    for node in nodes["data_source"]:
        seen = {"dataset": str(node.props.get("dataset", node.dedup_key))}
        out += [a for h in node.props.get("reporting_hosts", []) if (a := _host_or_ip(h, seen))]
    for node in nodes["sensor"]:
        seen = {"dataset": f"sensor:{node.props.get('sensor_kind', 'other')}"}
        if a := _host_or_ip(str(node.props.get("name", "")), seen):
            out.append(a)
    for node in nodes["key_terrain"]:
        props = node.props
        seen = {"dataset": f"key_terrain:{props.get('name', node.dedup_key)}"}
        hosts = [str(h) for h in props.get("hosts", [])]
        ips = [ip for i in props.get("ips", []) if (ip := parse_ip(str(i)))]
        for host in hosts:
            if a := _host_or_ip(host, seen):
                # one host with its addresses: link them; with several hosts we cannot tell
                if len(hosts) == 1 and a.kind is AssetKind.HOST:
                    a.ips = list(ips)
                out.append(a)
        out += [AssetInput(kind=AssetKind.IP, key=ip, ips=[ip], seen_in=[seen]) for ip in ips]
        name = str(props.get("name", "")).strip()
        if props.get("terrain_kind") == "service" and name:
            out.append(AssetInput(kind=AssetKind.SERVICE, key=name, names=[name], seen_in=[seen]))
        elif props.get("terrain_kind") == "account" and name:
            out.append(AssetInput(kind=AssetKind.ACCOUNT, key=name, names=[name], seen_in=[seen]))
    for node in nodes["host_inventory"]:
        seen = {"dataset": "host_inventory"}
        out += [a for h in node.props.get("hosts", []) if (a := _host_or_ip(h, seen))]
    _enrich_hosts(out, nodes["host_addresses"], nodes["host_inventory"])
    return out


def _enrich_hosts(assets: list[AssetInput], address_nodes: list[Any], inventory: list[Any]) -> None:
    """Own addresses (from the events' ``host.ip``) and the domain-controller role (from the
    directory inventory) onto the host assets. Machine-derived: no analyst fact is created."""
    addresses: dict[str, list[str]] = {}
    for node in address_nodes:
        for host, ips in node.props.get("hosts", {}).items():
            addresses.setdefault(normalise_host(host), []).extend(str(i) for i in ips)
    controllers = {
        normalise_host(str(h))
        for node in inventory
        for h in node.props.get("domain_controllers", [])
    }
    for asset in assets:
        if asset.kind is not AssetKind.HOST:
            continue
        key = normalise_host(asset.key)
        asset.ips = [*asset.ips, *(i for i in addresses.get(key, []) if i not in asset.ips)]
        if key in controllers:
            asset.roles = [*asset.roles, Role.DOMAIN_CONTROLLER.value]


async def sync_assets_from_env(
    target: KnowledgeService | SessionFactory,
    operation: Operation,
    *,
    sessions: SessionFactory | None = None,
    actor: Actor = SYSTEM,
) -> tuple[int, int]:
    """Upsert assets of ``operation.environment`` from its environment graph.

    ``target`` is a KnowledgeService (then ``sessions`` is required to read the graph) or a
    session factory (a service is built on it). Returns (created, updated).
    """
    if isinstance(target, KnowledgeService):
        if sessions is None:
            raise ValueError("sessions are required when a KnowledgeService is passed")
        knowledge = target
    else:
        sessions = target
        knowledge = KnowledgeService(target)
    assets = await collect_assets(sessions, operation)
    return await knowledge.upsert_assets(
        operation.environment,
        assets,
        actor=actor,
        origin=Origin.DISCOVERY,
        source=f"operation:{operation.name}",
    )
