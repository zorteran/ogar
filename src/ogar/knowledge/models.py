"""Vocabularies and value objects of the knowledge package."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class Role(StrEnum):
    """Controlled vocabulary for what an asset is. ``other`` carries the detail in the statement."""

    VULNERABILITY_SCANNER = "vulnerability_scanner"
    PRINTER = "printer"
    DOMAIN_CONTROLLER = "domain_controller"
    DNS_SERVER = "dns_server"
    PROXY = "proxy"
    MAIL_SERVER = "mail_server"
    FILE_SERVER = "file_server"
    WEB_SERVER = "web_server"
    DATABASE = "database"
    BACKUP_SERVER = "backup_server"
    MONITORING = "monitoring"
    JUMP_HOST = "jump_host"
    ADMIN_WORKSTATION = "admin_workstation"
    NETWORK_DEVICE = "network_device"
    IOT = "iot"
    HONEYPOT = "honeypot"
    OTHER = "other"


class SubjectKind(StrEnum):
    HOST = "host"
    IP = "ip"
    CIDR = "cidr"
    ACCOUNT = "account"
    #: executable or script file name, matched without its path (ADR-016)
    PROCESS = "process"
    #: DNS name, matched exactly or as a suffix at a label boundary (ADR-016)
    DOMAIN = "domain"


class FactStatus(StrEnum):
    """Only ``active`` facts are context for agents; the others are never shown to them."""

    ACTIVE = "active"
    PROPOSED = "proposed"
    REJECTED = "rejected"


class AssetKind(StrEnum):
    HOST = "host"
    IP = "ip"
    SUBNET = "subnet"
    ACCOUNT = "account"
    SERVICE = "service"


class Origin(StrEnum):
    DISCOVERY = "discovery"
    IMPORT = "import"
    MANUAL = "manual"


MAX_STATEMENT = 500
MAX_EXPECTED = 300
MAX_EXPLAINS = 20


class MatchedFact(BaseModel):
    """A fact that applies to an entity, as found by code (never by the LLM)."""

    entity: str
    fact_id: str  # 8-hex short id
    role: str
    statement: str
    expected_behaviour: str | None = None
    author: str  # "human:jkowalski"
    created_at: datetime
    subject: str
    subject_kind: str
    #: exact | asset (name<->IP link through an asset) | cidr | suffix (domain facts)
    via: str = "exact"
    #: ATT&CK ids the fact explains (ADR-023); empty = context only
    explains_techniques: list[str] = Field(default_factory=list)


class HostMention(BaseModel):
    """A host asset that a text refers to, found by code: by one of its addresses (``address``
    set, ``name`` is the host owning it) or by its name (``address`` is None)."""

    name: str
    address: str | None = None
    domain_controller: bool = False


class FactView(BaseModel):
    id: str
    ref: str
    environment: str
    subject_kind: str
    subject: str
    role: str
    statement: str
    expected_behaviour: str | None
    author: str
    created_at: datetime
    valid_until: datetime | None
    revoked_at: datetime | None
    revoked_by: str | None
    classification: str
    status: str = "active"
    proposed_by: str | None = None
    source_ref: str | None = None
    decided_by: str | None = None
    decided_at: datetime | None = None
    decision_reason: str | None = None
    #: ATT&CK ids the fact explains (ADR-023); empty = context only
    explains_techniques: list[str] = Field(default_factory=list)

    @property
    def active(self) -> bool:
        return self.status == FactStatus.ACTIVE and self.revoked_at is None


class FactDraft(BaseModel):
    """A fact an analyst may choose to propose; nothing is stored until they do."""

    subject_kind: SubjectKind
    subject: str = Field(min_length=1, max_length=255)
    role: Role = Role.OTHER
    statement: str = Field(min_length=1, max_length=MAX_STATEMENT)
    expected_behaviour: str | None = Field(default=None, max_length=MAX_EXPECTED)
    explains_techniques: list[str] = Field(default_factory=list, max_length=MAX_EXPLAINS)


class AssetView(BaseModel):
    id: str
    environment: str
    kind: str
    key: str
    names: list[str]
    ips: list[str]
    os: str | None
    first_seen: datetime
    last_seen: datetime
    seen_in: list[dict[str, Any]]
    origin: str
    classification: str
    #: machine-derived roles (``Role`` values, e.g. ``domain_controller`` from the directory
    #: inventory); analyst statements stay facts
    roles: list[str] = Field(default_factory=list)

    @property
    def domain_controller(self) -> bool:
        return Role.DOMAIN_CONTROLLER.value in self.roles


class AssetInput(BaseModel):
    """One asset as seen by a source (discovery, import). ``key`` is normalised by the service."""

    kind: AssetKind
    key: str
    names: list[str] = Field(default_factory=list)
    ips: list[str] = Field(default_factory=list)
    os: str | None = None
    seen_in: list[dict[str, Any]] = Field(default_factory=list)
    #: machine-derived roles (``Role`` values); merged as a union on upsert
    roles: list[str] = Field(default_factory=list)
