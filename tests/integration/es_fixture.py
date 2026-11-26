"""Real Elasticsearch for contract/integration tests.

Uses ``OGAR_TEST_ES_URL`` when set (e.g. the lab cluster), otherwise starts a throw-away
container. Seeding goes through a plain HTTP client on purpose: the backend under test has
no way to write.
"""

from __future__ import annotations

import atexit
import json
import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import httpx

from ogar.backends.elastic import ElasticBackend
from ogar.config import ElasticConfig

ES_IMAGE = os.environ.get(
    "OGAR_TEST_ES_IMAGE", "docker.elastic.co/elasticsearch/elasticsearch:9.3.0"
)
_state: dict[str, Any] = {}

TEMPLATE = {
    "index_patterns": ["logs-*", "secret-*"],
    "priority": 500,
    "template": {
        "settings": {"number_of_shards": 1, "number_of_replicas": 0},
        "mappings": {
            "dynamic_templates": [
                {"strings": {"match_mapping_type": "string", "mapping": {"type": "keyword"}}}
            ],
            "properties": {"@timestamp": {"type": "date"}},
        },
    },
}


def es_url() -> str:
    if url := os.environ.get("OGAR_TEST_ES_URL"):
        return url
    if "url" not in _state:
        from testcontainers.core.container import DockerContainer
        from testcontainers.core.waiting_utils import wait_for_logs

        container = (
            DockerContainer(ES_IMAGE)
            .with_env("discovery.type", "single-node")
            .with_env("xpack.security.enabled", "false")
            .with_env("ES_JAVA_OPTS", "-Xms512m -Xmx512m")
            .with_exposed_ports(9200)
        )
        container.start()
        atexit.register(container.stop)
        wait_for_logs(container, "started", timeout=180)
        _state["container"] = container
        _state["url"] = (
            f"http://{container.get_container_host_ip()}:{container.get_exposed_port(9200)}"
        )
    return str(_state["url"])


async def _wait_ready(admin: httpx.AsyncClient, attempts: int = 180) -> None:
    """The container log says "started" before the HTTP port answers: poll the health API."""
    import asyncio

    for _ in range(attempts):
        try:
            if (await admin.get("/_cluster/health")).status_code == 200:
                return
        except httpx.HTTPError:
            pass
        await asyncio.sleep(1)
    raise RuntimeError("search cluster did not become ready")


@asynccontextmanager
async def seeded_elastic_backend(
    indices: dict[str, list[dict[str, Any]]],
) -> AsyncIterator[ElasticBackend]:
    url = es_url()
    async with httpx.AsyncClient(base_url=url, timeout=60) as admin:
        await _wait_ready(admin)
        await admin.put("/_index_template/ogar-test", json=TEMPLATE)
        for name in indices:
            await admin.delete(f"/{name}", params={"ignore_unavailable": "true"})
        lines: list[str] = []
        for name, docs in indices.items():
            for doc in docs:
                lines.append(json.dumps({"index": {"_index": name}}))
                lines.append(json.dumps(doc))
        response = await admin.post(
            "/_bulk",
            params={"refresh": "true"},
            content="\n".join(lines) + "\n",
            headers={"Content-Type": "application/x-ndjson"},
        )
        response.raise_for_status()
        assert not response.json()["errors"], response.text[:500]
    backend = ElasticBackend(ElasticConfig(url=url, verify_tls=False))
    try:
        yield backend
    finally:
        await backend.aclose()


OS_IMAGE = os.environ.get("OGAR_TEST_OS_IMAGE", "opensearchproject/opensearch:2.19.1")


def os_url() -> str:
    if url := os.environ.get("OGAR_TEST_OS_URL"):
        return url
    if "os_url" not in _state:
        from testcontainers.core.container import DockerContainer

        container = (
            DockerContainer(OS_IMAGE)
            .with_env("discovery.type", "single-node")
            .with_env("DISABLE_SECURITY_PLUGIN", "true")
            .with_env("DISABLE_INSTALL_DEMO_CONFIG", "true")
            .with_env("OPENSEARCH_JAVA_OPTS", "-Xms512m -Xmx512m")
            .with_exposed_ports(9200)
        )
        container.start()
        atexit.register(container.stop)
        _state["os_url"] = (
            f"http://{container.get_container_host_ip()}:{container.get_exposed_port(9200)}"  # readiness is polled over HTTP by the caller
        )
    return str(_state["os_url"])


@asynccontextmanager
async def seeded_opensearch_backend(
    indices: dict[str, list[dict[str, Any]]],
) -> AsyncIterator[Any]:
    import asyncio

    from ogar.backends.opensearch import OpenSearchBackend

    url = os_url()
    async with httpx.AsyncClient(base_url=url, timeout=60) as admin:
        for _ in range(180):
            try:
                if (await admin.get("/_cluster/health")).status_code == 200:
                    break
            except httpx.HTTPError:
                pass
            await asyncio.sleep(1)
        await admin.put("/_index_template/ogar-test", json=TEMPLATE)
        for name in indices:
            await admin.delete(f"/{name}", params={"ignore_unavailable": "true"})
        lines: list[str] = []
        for name, docs in indices.items():
            for doc in docs:
                lines.append(json.dumps({"index": {"_index": name}}))
                lines.append(json.dumps(doc))
        response = await admin.post(
            "/_bulk",
            params={"refresh": "true"},
            content="\n".join(lines) + "\n",
            headers={"Content-Type": "application/x-ndjson"},
        )
        response.raise_for_status()
        assert not response.json()["errors"], response.text[:500]
    backend = OpenSearchBackend(ElasticConfig(url=url, verify_tls=False))
    try:
        yield backend
    finally:
        await backend.aclose()
