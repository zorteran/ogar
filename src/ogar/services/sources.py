"""Sources defined in the UI (ADR-020): stored in the database, editable, hot-reloaded.

A source from the configuration file stays what it was (read-only here, shown as "from file").
A stored source becomes an ordinary ``SourceConfig`` laid over the settings, so everything that
resolves sources and environments - the query guard above all - works on it unchanged. The
secret is encrypted at rest and never leaves this module except inside that ``SourceConfig``.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ogar.audit import log as audit
from ogar.backends.base import BackendError, SiemBackend
from ogar.backends.registry import create_siem_backend
from ogar.config import (
    ArkimeConfig,
    ElasticConfig,
    EnvironmentConfig,
    NetworkConfig,
    Settings,
    SiemConfig,
    SourceConfig,
)
from ogar.db.models import SourceRow
from ogar.domain.models import Actor, TimeRange, is_alert_index
from ogar.services import secretbox

NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
ENV_RE = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")


class SourceInputError(ValueError):
    """The request cannot be carried out as given; the message is shown to the user."""


class ArkimeInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: str = Field(max_length=500)
    auth: Literal["digest", "basic", "none"] = "digest"
    username: str | None = Field(default=None, max_length=128)
    #: None = keep the stored password
    password: SecretStr | None = None


class SourceInput(BaseModel):
    """What an administrator enters. ``api_key`` / Arkime ``password`` left out on an update
    mean "keep what is stored" - the UI never gets a secret back to show."""

    model_config = ConfigDict(extra="forbid")

    environment: str = Field(default="default", max_length=64)
    is_primary: bool = False
    kind: Literal["elastic", "opensearch"] = "elastic"
    url: str = Field(max_length=500)
    verify_tls: bool = True
    ca_pem: str | None = Field(default=None, max_length=64_000)
    api_key: SecretStr | None = None
    kibana_url: str | None = Field(default=None, max_length=500)
    kibana_space: str = Field(default="default", max_length=64)
    remote_query: Literal["auto", "esql", "search"] = "auto"
    arkime: ArkimeInput | None = None
    enabled: bool = True

    @field_validator("url", "kibana_url")
    @classmethod
    def _http_url(cls, value: str | None) -> str | None:
        if value is None or value == "":
            return None
        parts = urlsplit(value.strip())
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("an http(s) URL with a host is expected")
        if parts.username or parts.password:
            raise ValueError("put credentials in the key field, not in the URL")
        return value.strip().rstrip("/")

    @field_validator("environment")
    @classmethod
    def _env(cls, value: str) -> str:
        if not ENV_RE.match(value):
            raise ValueError("environment: lower-case letters, digits, - and _")
        return value

    @field_validator("ca_pem")
    @classmethod
    def _pem(cls, value: str | None) -> str | None:
        if value is None or not value.strip():
            return None
        if "-----BEGIN CERTIFICATE-----" not in value:
            raise ValueError("a PEM certificate (-----BEGIN CERTIFICATE-----) is expected")
        return value.strip() + "\n"


class SourceView(BaseModel):
    """What the UI may see: everything except secrets (only whether one is stored)."""

    name: str
    origin: Literal["file", "stored"]
    environment: str
    is_primary: bool
    kind: str
    url: str
    verify_tls: bool
    has_ca: bool
    has_api_key: bool
    kibana_url: str | None
    kibana_space: str
    remote_query: str
    arkime: dict[str, Any] | None
    enabled: bool = True
    version: int | None = None
    updated_by: str | None = None
    updated_at: datetime | None = None


def _stored_view(row: SourceRow) -> SourceView:
    return SourceView(
        name=row.name,
        origin="stored",
        environment=row.environment,
        is_primary=row.is_primary,
        kind=row.kind,
        url=row.url,
        verify_tls=row.verify_tls,
        has_ca=bool(row.ca_pem),
        has_api_key=bool(row.secret_enc),
        kibana_url=row.kibana_url,
        kibana_space=row.kibana_space,
        remote_query=row.remote_query,
        arkime=row.arkime,
        enabled=row.enabled,
        version=row.version,
        updated_by=row.updated_by,
        updated_at=row.updated_at,
    )


def file_views(settings: Settings, stored: set[str]) -> list[SourceView]:
    out = []
    for env_name in settings.environment_names():
        env = settings.environment_def(env_name)
        for name in env.sources:
            if name in stored:
                continue
            cfg = settings.source(name)
            conn = cfg.siem.opensearch if cfg.siem.backend == "opensearch" else cfg.siem.elastic
            out.append(
                SourceView(
                    name=name,
                    origin="file",
                    environment=env_name,
                    is_primary=name == env.primary,
                    kind=cfg.siem.backend,
                    url=conn.url,
                    verify_tls=conn.verify_tls,
                    has_ca=conn.ca_path is not None,
                    has_api_key=conn.api_key is not None,
                    kibana_url=conn.kibana_url,
                    kibana_space=conn.kibana_space,
                    remote_query=conn.remote_query,
                    arkime={"url": cfg.network.arkime.url, "auth": cfg.network.arkime.auth}
                    if cfg.network.backend == "arkime"
                    else None,
                )
            )
    return out


# ------------------------------------------------------------------ rows -> configuration


def _ca_file(settings: Settings, name: str, pem: str | None) -> Path | None:
    """The backends take a CA file, the database holds the PEM: write it out (public data)."""
    if not pem:
        return None
    directory = Path(settings.secrets.run_dir) / "sources"
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{name}.ca.pem"
    if not path.exists() or path.read_text(encoding="utf-8") != pem:
        path.write_text(pem, encoding="utf-8")
    return path


def to_config(settings: Settings, row: SourceRow) -> SourceConfig:
    secret = secretbox.unseal(settings, row.secret_enc)
    conn = ElasticConfig(
        url=row.url,
        api_key=secret.get("api_key"),
        kibana_url=row.kibana_url,
        kibana_space=row.kibana_space,
        verify_tls=row.verify_tls,
        ca_path=_ca_file(settings, row.name, row.ca_pem),
        remote_query=row.remote_query,
    )
    siem = (
        SiemConfig(backend="opensearch", opensearch=conn)
        if row.kind == "opensearch"
        else SiemConfig(backend="elastic", elastic=conn)
    )
    network = NetworkConfig()
    if row.arkime:
        network = NetworkConfig(
            backend="arkime",
            arkime=ArkimeConfig(
                url=row.arkime["url"],
                auth=row.arkime.get("auth", "digest"),
                username=row.arkime.get("username"),
                password=secret.get("arkime_password"),
            ),
        )
    return SourceConfig(siem=siem, network=network)


def apply_overlay(settings: Settings, rows: list[SourceRow]) -> list[str]:
    """Lay the stored sources over ``settings`` IN PLACE (everything that holds the settings
    object sees the change). Returns notes about rows that could not be used; such a source is
    left out rather than stopping the instance.

    The settings keep a private record of what the file defined, so the overlay can be redone
    from scratch after every change."""
    base = getattr(settings, "_ogar_file_base", None)
    if base is None:
        implicit = {n: settings.environment_def(n) for n in settings.environment_names()}
        base = {
            # every source the file defines, including the implicit `default` built from the
            # top-level siem/network (it stops being implied once `sources` is non-empty)
            "sources": {
                name: settings.source(name)
                for name in dict.fromkeys(
                    [*settings.sources, *(m for e in implicit.values() for m in e.sources)]
                )
            },
            "environments": dict(settings.environments),
            "implicit": implicit,
        }
        object.__setattr__(settings, "_ogar_file_base", base)
    sources = dict(base["sources"])
    file_envs = base["implicit"]
    env_sources: dict[str, list[str]] = {n: list(e.sources) for n, e in file_envs.items()}
    env_primary: dict[str, str] = {n: e.primary for n, e in file_envs.items()}
    notes: list[str] = []
    used = False
    for row in sorted(rows, key=lambda r: r.name):
        if not row.enabled:
            continue
        if row.name in base["sources"] or any(row.name in e.sources for e in file_envs.values()):
            notes.append(f"source {row.name!r}: the name is taken by the configuration file")
            continue
        try:
            sources[row.name] = to_config(settings, row)
        except (secretbox.SecretError, ValueError) as exc:
            notes.append(f"source {row.name!r} not loaded: {exc}")
            continue
        used = True
        env_sources.setdefault(row.environment, []).append(row.name)
        if row.is_primary or row.environment not in env_primary:
            env_primary[row.environment] = row.name
    settings.sources.clear()
    settings.sources.update(sources)
    settings.environments.clear()
    if used or base["environments"]:
        # the implicit single environment of a file without `environments:` must become
        # explicit once another environment exists next to it
        for name, members in env_sources.items():
            settings.environments[name] = EnvironmentConfig(
                sources=members, primary=env_primary[name]
            )
    return notes


# ------------------------------------------------------------------ changes


def _check_name(name: str, settings: Settings) -> None:
    if not NAME_RE.match(name):
        raise SourceInputError("name: a lower-case letter, then letters, digits, - or _ (max 32)")
    base = getattr(settings, "_ogar_file_base", None)
    file_names = set(base["sources"]) if base else set(settings.sources)
    if name in file_names or (base is None and name in settings.source_names()):
        raise SourceInputError(f"source {name!r} is defined in the configuration file")
    if base and any(name in e.sources for e in base["implicit"].values()):
        raise SourceInputError(f"source {name!r} is defined in the configuration file")


def _secret(settings: Settings, old: str | None, body: SourceInput) -> str | None:
    values = secretbox.unseal(settings, old) if old else {}
    if body.api_key is not None:
        key = body.api_key.get_secret_value().strip()
        values.pop("api_key", None)
        if key:
            values["api_key"] = key
    if body.arkime is None:
        values.pop("arkime_password", None)
    elif body.arkime.password is not None:
        values["arkime_password"] = body.arkime.password.get_secret_value()
    return secretbox.seal(settings, values) if values else None


def _arkime(body: SourceInput) -> dict[str, Any] | None:
    if body.arkime is None:
        return None
    return {"url": body.arkime.url, "auth": body.arkime.auth, "username": body.arkime.username}


_AUDITED = ("environment", "is_primary", "kind", "url", "verify_tls", "kibana_url",
            "kibana_space", "remote_query", "enabled")  # fmt: skip


async def _demote_other_primaries(session: AsyncSession, row: SourceRow) -> None:
    if not row.is_primary:
        return
    others = (
        await session.execute(
            select(SourceRow).where(
                SourceRow.environment == row.environment, SourceRow.name != row.name
            )
        )
    ).scalars()
    for other in others:
        other.is_primary = False


async def create_source(
    session: AsyncSession, settings: Settings, *, name: str, body: SourceInput, actor: Actor
) -> SourceView:
    _check_name(name, settings)
    if await session.scalar(select(SourceRow.id).where(SourceRow.name == name)) is not None:
        raise SourceInputError(f"source {name!r} already exists")
    row = SourceRow(
        name=name,
        environment=body.environment,
        is_primary=body.is_primary,
        kind=body.kind,
        url=body.url,
        verify_tls=body.verify_tls,
        ca_pem=body.ca_pem,
        kibana_url=body.kibana_url,
        kibana_space=body.kibana_space,
        remote_query=body.remote_query,
        arkime=_arkime(body),
        secret_enc=_secret(settings, None, body),
        enabled=body.enabled,
        created_by=str(actor),
        updated_by=str(actor),
    )
    session.add(row)
    await session.flush()
    await _demote_other_primaries(session, row)
    audit.record(
        session, actor=actor, action="source.create", outcome="ok", object_ref=name,
        detail={k: getattr(row, k) for k in _AUDITED} | {"has_api_key": bool(row.secret_enc)},
    )  # fmt: skip
    return _stored_view(row)


async def update_source(
    session: AsyncSession, settings: Settings, *, name: str, body: SourceInput, actor: Actor
) -> SourceView:
    row = (
        await session.execute(select(SourceRow).where(SourceRow.name == name))
    ).scalar_one_or_none()
    if row is None:
        raise SourceInputError(f"no stored source named {name!r}")
    before = {k: getattr(row, k) for k in _AUDITED}
    had_ca = bool(row.ca_pem)
    old_secret = row.secret_enc
    row.environment, row.is_primary, row.kind = body.environment, body.is_primary, body.kind
    row.url, row.verify_tls = body.url, body.verify_tls
    if body.ca_pem is not None or not body.verify_tls:
        row.ca_pem = body.ca_pem
    row.kibana_url, row.kibana_space = body.kibana_url, body.kibana_space
    row.remote_query, row.enabled = body.remote_query, body.enabled
    row.arkime = _arkime(body)
    row.secret_enc = _secret(settings, old_secret, body)
    row.version += 1
    row.updated_by, row.updated_at = str(actor), datetime.now(UTC)
    await _demote_other_primaries(session, row)
    changed = {k: [before[k], getattr(row, k)] for k in _AUDITED if before[k] != getattr(row, k)}
    if body.api_key is not None:
        changed["api_key"] = ["(rotated)"]  # the fact, never the value
    if bool(row.ca_pem) != had_ca or body.ca_pem is not None:
        changed["ca"] = ["(replaced)"]
    audit.record(
        session, actor=actor, action="source.update", outcome="ok", object_ref=name,
        detail={"version": row.version, "changed": changed},
    )  # fmt: skip
    return _stored_view(row)


async def list_rows(session: AsyncSession) -> list[SourceRow]:
    return list((await session.execute(select(SourceRow).order_by(SourceRow.name))).scalars())


async def list_views(session: AsyncSession, settings: Settings) -> list[SourceView]:
    rows = await list_rows(session)
    views = [_stored_view(r) for r in rows]
    return sorted([*file_views(settings, {r.name for r in rows}), *views], key=lambda v: v.name)


# ------------------------------------------------------------------ checking a connection


class ProbeWarning(BaseModel):
    """A warning of the probe: ``code`` is stable (a UI translates it), ``text`` is English."""

    code: str
    text: str


class AlertPattern(BaseModel):
    pattern: str
    #: documents in the last 30 days; null when they could not be counted
    doc_count: int | None = None


class ProbeResult(BaseModel):
    ok: bool
    error: str | None = None
    backend: str | None = None
    languages: list[str] = Field(default_factory=list)
    remote_clusters: list[dict[str, Any]] = Field(default_factory=list)
    #: what the key can read in the last 30 days: dataset -> documents
    datasets: dict[str, int] = Field(default_factory=dict)
    #: index / data-stream patterns worth offering as a scope, most data first
    patterns: list[str] = Field(default_factory=list)
    #: SIEM alert indices the key can see (``.alerts-security.alerts-default`` ...), kept apart
    #: from ``patterns`` because an operation's scope lists them separately; most documents
    #: first. Empty with a warning (``alert_indices_not_found`` / ``alert_discovery_failed``)
    #: when none can be found with this key.
    alert_patterns: list[AlertPattern] = Field(default_factory=list)
    #: the texts of ``warnings`` (kept for older clients)
    notes: list[str] = Field(default_factory=list)
    warnings: list[ProbeWarning] = Field(default_factory=list)

    def warn(self, code: str, text: str) -> None:
        self.warnings.append(ProbeWarning(code=code, text=text))
        self.notes.append(text)


#: where SIEM alerts live (Kibana detection engine, legacy signals); dot-prefixed patterns match
#: these hidden indices on the read-only ``_resolve/index`` path the transport already allows
ALERT_PROBE_PATTERNS = [".alerts-*", ".siem-signals-*"]
#: documents are counted for at most this many alert indices (one discovery each)
MAX_ALERT_COUNTS = 5


def _host_note(url: str) -> str | None:
    host = urlsplit(url).hostname or ""
    try:
        if ipaddress.ip_address(host).is_global:
            return "the address is a public internet address - OGAR is meant for internal sources"
    except ValueError:
        return None
    return None


def suggest_patterns(indices: list[str]) -> list[str]:
    """Scope patterns from concrete index / data-stream names: ``logs-system.security-default``
    -> ``logs-*``; a remote one keeps its alias (``sonda01:filebeat-*``)."""
    out: dict[str, int] = {}
    for name in indices:
        alias, sep, index = name.rpartition(":")
        index = index.lstrip(".")
        if index.startswith(("ds-", "internal", "kibana", "fleet", "security", "apm")):
            parts = index.split("-")
            index = "-".join(parts[1:]) if index.startswith("ds-") and len(parts) > 2 else ""
        if not index or index.startswith(("kibana", "fleet", "security", "internal")):
            continue
        prefix = re.split(r"[-_.]", index, maxsplit=1)[0]
        pattern = f"{alias}{sep}{prefix}-*" if prefix != index else f"{alias}{sep}{index}"
        out[pattern] = out.get(pattern, 0) + 1
    return [p for p, _ in sorted(out.items(), key=lambda kv: (-kv[1], kv[0]))][:40]


async def _probe_alerts(
    backend: SiemBackend, result: ProbeResult, window: TimeRange
) -> list[AlertPattern]:
    """Alert indices the key can see. Never an error: what cannot be found is a warning."""
    try:
        report = await backend.discover(ALERT_PROBE_PATTERNS, window)
    except BackendError as exc:
        result.warn(
            "alert_discovery_failed",
            f"alert indices could not be listed with this key ({str(exc)[:160]})",
        )
        return []
    names = sorted({st.name for st in report.streams if is_alert_index(st.name)})
    if not names:
        result.warn(
            "alert_indices_not_found",
            "no alert index is visible to this key (none exist, or it lacks the privilege)",
        )
        return []
    counts: dict[str, int | None] = {n: None for n in names}
    if len(names) == 1:
        counts[names[0]] = sum(d.doc_count for d in report.datasets)
    else:
        for name in names[:MAX_ALERT_COUNTS]:
            try:
                one = await backend.discover([name], window)
            except BackendError:
                continue
            counts[name] = sum(d.doc_count for d in one.datasets)
    ranked = sorted(names, key=lambda n: (-(counts[n] or 0), n))
    return [AlertPattern(pattern=n, doc_count=counts[n]) for n in ranked]


async def probe(cfg: SourceConfig) -> ProbeResult:
    """Ask a source what it is and what the key can see. Read-only by construction: it goes
    through the same backend, with the same (method, path) allowlist, as every query."""
    conn = cfg.siem.opensearch if cfg.siem.backend == "opensearch" else cfg.siem.elastic
    result = ProbeResult(ok=False, backend=cfg.siem.backend)
    if (note := _host_note(conn.url)) is not None:
        result.warn("public_address", note)
    if not conn.verify_tls:
        result.warn("tls_verification_off", "certificate verification is OFF for this source")
    backend = create_siem_backend(cfg)
    try:
        caps = await backend.capabilities()
        result.languages = [lang.value for lang in caps.languages]
        try:
            remotes = await backend.remote_clusters()
            result.remote_clusters = [r.model_dump(mode="json") for r in remotes]
        except BackendError as exc:
            # a plain read key cannot list them on some versions: not an error of the source
            needs_monitor = "unauthorized" in str(exc)
            result.warn(
                "remote_clusters_need_monitor" if needs_monitor else "remote_clusters_not_visible",
                "remote clusters are not visible to this key"
                + (" (it lacks the cluster privilege 'monitor')" if needs_monitor else ""),
            )
        now = datetime.now(UTC)
        patterns = ["*", *[f"{r['alias']}:*" for r in result.remote_clusters if r.get("alias")]]
        report = await backend.discover(
            patterns, TimeRange(start=now - timedelta(days=30), end=now)
        )
        result.datasets = {d.dataset: d.doc_count for d in report.datasets if d.dataset}
        names = [st.name for st in report.streams]
        result.patterns = suggest_patterns(names)
        if not names:
            result.warn("no_indices_visible", "the key sees no indices: check its index privileges")
        result.alert_patterns = await _probe_alerts(
            backend, result, TimeRange(start=now - timedelta(days=30), end=now)
        )
        result.ok = True
    except BackendError as exc:
        result.error = str(exc)
    except Exception as exc:  # a wrong URL or certificate surfaces here in many shapes
        result.error = f"{type(exc).__name__}: {exc}"[:400]
    finally:
        await backend.aclose()
    return result
