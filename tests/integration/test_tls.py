"""OGAR's TLS path against a real Elasticsearch speaking HTTPS.

A throw-away CA and a server certificate (SAN: ``localhost`` only) are generated at test time
with ``openssl`` (the test is skipped without it) and never leave the temp dir. The cluster runs
with security and HTTP TLS on; OGAR connects with a read-only API key, as in production.
"""

from __future__ import annotations

import asyncio
import logging
import shutil
import ssl
import subprocess
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from pydantic import SecretStr

from ogar.backends.base import BackendError, QueryLanguage, QueryRequest
from ogar.backends.elastic import ElasticBackend
from ogar.backends.opensearch import OpenSearchBackend
from ogar.config import ElasticConfig
from ogar.domain.models import TimeRange
from tests.integration.es_fixture import ES_IMAGE

pytestmark = pytest.mark.integration

PASSWORD = "tls-test-password"
DOC_TIME = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
WINDOW = TimeRange(start=DOC_TIME - timedelta(hours=1), end=DOC_TIME + timedelta(hours=1))


def _openssl(*args: str, cwd: Path) -> None:
    subprocess.run(["openssl", *args], cwd=cwd, check=True, capture_output=True)


def _make_pki(root: Path) -> None:
    """ca.crt, other-ca.crt (unrelated), server.crt/server.key signed by ca (SAN: localhost)."""
    for name in ("ca", "other-ca"):
        _openssl(
            "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{name}.key",
            "-out", f"{name}.crt", "-days", "2", "-subj", f"/CN=ogar-test-{name}", cwd=root,
        )  # fmt: skip
    _openssl(
        "req", "-newkey", "rsa:2048", "-nodes", "-keyout", "server.key", "-out", "server.csr",
        "-subj", "/CN=localhost", cwd=root,
    )  # fmt: skip
    (root / "ext.cnf").write_text("subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\n")
    _openssl(
        "x509", "-req", "-in", "server.csr", "-CA", "ca.crt", "-CAkey", "ca.key",
        "-CAcreateserial", "-out", "server.crt", "-days", "2", "-extfile", "ext.cnf", cwd=root,
    )  # fmt: skip
    root.chmod(0o755)
    for f in root.iterdir():
        f.chmod(0o644)  # the ES user inside the container must be able to read the mounts


@dataclass
class TlsEs:
    port: int
    pki: Path
    api_key: str

    @property
    def url(self) -> str:
        return f"https://localhost:{self.port}"

    def config(self, **kw: object) -> ElasticConfig:
        kw.setdefault("url", self.url)
        return ElasticConfig(api_key=SecretStr(self.api_key), **kw)  # type: ignore[arg-type]


async def _setup(port: int, pki: Path) -> str:
    """Wait for the cluster, seed one document, mint a read-only API key (all over verified TLS)."""
    auth = httpx.BasicAuth("elastic", PASSWORD)
    async with httpx.AsyncClient(
        base_url=f"https://localhost:{port}",
        verify=ssl.create_default_context(cafile=str(pki / "ca.crt")),
        auth=auth,
        timeout=60,
    ) as admin:
        for _ in range(180):
            try:
                if (await admin.get("/_cluster/health")).status_code == 200:
                    break
            except httpx.HTTPError:
                pass
            await asyncio.sleep(1)
        else:
            raise RuntimeError("TLS cluster did not become ready")
        (await admin.put("/_index_template/ogar-tls", json=_TEMPLATE)).raise_for_status()
        (
            await admin.post(
                "/logs-tls/_doc",
                params={"refresh": "true"},
                json={"@timestamp": DOC_TIME.isoformat(), "host": {"name": "tls-host"}},
            )
        ).raise_for_status()
        resp = await admin.post(
            "/_security/api_key",
            json={
                "name": "ogar-tls-readonly",
                "role_descriptors": {
                    "ogar_read": {
                        "cluster": [],
                        "indices": [
                            {"names": ["logs-*"], "privileges": ["read", "view_index_metadata"]}
                        ],
                    }
                },
            },
        )
        resp.raise_for_status()
        return str(resp.json()["encoded"])


_TEMPLATE = {
    "index_patterns": ["logs-*"],
    "priority": 500,
    "template": {
        "mappings": {
            "dynamic_templates": [
                {"s": {"match_mapping_type": "string", "mapping": {"type": "keyword"}}}
            ],
            "properties": {"@timestamp": {"type": "date"}},
        }
    },
}


@pytest.fixture(scope="module")
def tls_es(tmp_path_factory: pytest.TempPathFactory) -> Iterator[TlsEs]:
    if shutil.which("openssl") is None:
        pytest.skip("openssl not available")
    from testcontainers.core.container import DockerContainer

    pki = tmp_path_factory.mktemp("pki")
    _make_pki(pki)
    conf = "/usr/share/elasticsearch/config/certs"
    container = (
        DockerContainer(ES_IMAGE)
        .with_env("discovery.type", "single-node")
        .with_env("ES_JAVA_OPTS", "-Xms512m -Xmx512m")
        .with_env("ELASTIC_PASSWORD", PASSWORD)
        .with_env("xpack.security.enabled", "true")
        .with_env("xpack.security.http.ssl.enabled", "true")
        .with_env("xpack.security.http.ssl.key", "certs/server.key")
        .with_env("xpack.security.http.ssl.certificate", "certs/server.crt")
        .with_env("xpack.security.http.ssl.certificate_authorities", "certs/ca.crt")
        .with_env("xpack.license.self_generated.type", "basic")
        .with_exposed_ports(9200)
    )
    for name in ("server.key", "server.crt", "ca.crt"):
        container.with_volume_mapping(str(pki / name), f"{conf}/{name}", "ro")
    container.start()
    try:
        port = int(container.get_exposed_port(9200))
        key = asyncio.run(_setup(port, pki))
        yield TlsEs(port=port, pki=pki, api_key=key)
    finally:
        container.stop()


@pytest.fixture
async def open_backends() -> AsyncIterator[list[ElasticBackend]]:
    made: list[ElasticBackend] = []
    yield made
    for backend in made:
        await backend.aclose()


async def _read_everything(backend: ElasticBackend) -> None:
    """field caps, discovery and a read-only ES|QL query: the paths OGAR really uses."""
    caps = await backend.field_caps(["logs-*"])
    assert "host.name" in caps
    report = await backend.discover(["logs-*"], WINDOW)
    assert report is not None
    result = await backend.execute(
        QueryRequest(
            language=QueryLanguage.ESQL,
            text="FROM logs-tls | STATS n = COUNT(*)",
            time_range=WINDOW,
        )
    )
    assert result.rows == [[1]]


async def test_ca_path_verifies_and_reads(
    tls_es: TlsEs, open_backends: list[ElasticBackend]
) -> None:
    backend = ElasticBackend(tls_es.config(ca_path=tls_es.pki / "ca.crt"))
    open_backends.append(backend)
    await _read_everything(backend)  # also proves the read-only API key works over TLS


async def test_no_ca_fails_closed(tls_es: TlsEs, open_backends: list[ElasticBackend]) -> None:
    backend = ElasticBackend(tls_es.config())  # verify_tls defaults to true, system trust only
    open_backends.append(backend)
    with pytest.raises(BackendError, match="CERTIFICATE_VERIFY_FAILED"):
        await backend.field_caps(["logs-*"])


async def test_unrelated_ca_is_refused(tls_es: TlsEs, open_backends: list[ElasticBackend]) -> None:
    backend = ElasticBackend(tls_es.config(ca_path=tls_es.pki / "other-ca.crt"))
    open_backends.append(backend)
    with pytest.raises(BackendError, match="CERTIFICATE_VERIFY_FAILED"):
        await backend.field_caps(["logs-*"])


async def test_hostname_mismatch_is_refused(
    tls_es: TlsEs, open_backends: list[ElasticBackend]
) -> None:
    # the certificate's SAN is "localhost" only; 127.0.0.1 reaches the same server
    backend = ElasticBackend(
        tls_es.config(url=f"https://127.0.0.1:{tls_es.port}", ca_path=tls_es.pki / "ca.crt")
    )
    open_backends.append(backend)
    with pytest.raises(BackendError, match=r"(?i)certificate"):
        await backend.field_caps(["logs-*"])


async def test_verify_off_works_and_warns(
    tls_es: TlsEs, open_backends: list[ElasticBackend], caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.WARNING, logger="ogar.backends.http"):
        backend = ElasticBackend(tls_es.config(verify_tls=False))
    open_backends.append(backend)
    assert "verification is DISABLED" in caplog.text
    await _read_everything(backend)


async def test_opensearch_client_honours_ca_options(tls_es: TlsEs) -> None:
    """Same options on the OpenSearch client, against the Elasticsearch HTTPS endpoint.

    Only the TLS handshake is under test: the GET / allowlisted call must either succeed or
    fail on auth (the key is an Elasticsearch ApiKey, OpenSearch sends Basic) - never on TLS.
    """
    good = OpenSearchBackend(tls_es.config(ca_path=tls_es.pki / "ca.crt"))
    bad = OpenSearchBackend(tls_es.config(ca_path=tls_es.pki / "other-ca.crt"))
    try:
        with pytest.raises(BackendError) as ok_exc:
            await good.field_caps(["logs-*"])
        assert "CERTIFICATE_VERIFY_FAILED" not in str(ok_exc.value)
        with pytest.raises(BackendError, match="CERTIFICATE_VERIFY_FAILED"):
            await bad.field_caps(["logs-*"])
    finally:
        await good.aclose()
        await bad.aclose()
