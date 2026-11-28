"""Configuration: ``config.yaml`` overlaid with ``OGAR_*`` environment variables.

Secrets (API keys, DB password) are expected in the environment, not in the YAML file.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class DatabaseConfig(BaseModel):
    url: str = "postgresql+asyncpg://ogar:ogar@127.0.0.1:5432/ogar"


class EvidenceConfig(BaseModel):
    root: Path = Path("var/evidence")


class ElasticConfig(BaseModel):
    url: str = "https://127.0.0.1:9200"
    api_key: SecretStr | None = None
    kibana_url: str | None = None
    kibana_space: str = "default"
    verify_tls: bool = True
    ca_path: Path | None = None
    timestamp_field: str = "@timestamp"
    #: how structured tools query remote clusters (ADR-015): "auto" = ES|QL unless discovery
    #: (or a licence refusal at run time) says it is blocked there, then plain search
    remote_query: Literal["auto", "esql", "search"] = "auto"


class SiemConfig(BaseModel):
    backend: Literal["elastic", "opensearch", "memory"] = "elastic"
    elastic: ElasticConfig = Field(default_factory=ElasticConfig)
    #: same connection options as Elastic; api_key carries base64(user:password) for Basic auth
    opensearch: ElasticConfig = Field(default_factory=ElasticConfig)


class ArkimeConfig(BaseModel):
    url: str = "http://127.0.0.1:8005"
    auth: Literal["digest", "basic", "header", "none"] = "digest"
    username: str | None = None
    password: SecretStr | None = None
    #: for auth=header: header name and value (value from the environment)
    header_name: str | None = None
    header_value: SecretStr | None = None
    verify_tls: bool = True
    ca_path: Path | None = None
    max_pcap_bytes: int = 50_000_000
    max_pcap_sessions: int = 50


#: remote-cluster alias a sensor Arkime is attached to (conservative: it ends up in a ledger
#: row, a log line and a tool argument)
CLUSTER_ALIAS = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_\-]{0,63}$")


class NetworkConfig(BaseModel):
    backend: Literal["arkime", "memory"] | None = None
    #: the Arkime of the source's LOCAL data (used when ``backend`` is set)
    arkime: ArkimeConfig = Field(default_factory=ArkimeConfig)
    #: extra Arkime instances, one per remote cluster (sensor) of the source, keyed by the
    #: remote-cluster alias (ADR-015); independent of ``backend``
    sensors: dict[str, ArkimeConfig] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _sensor_aliases(self) -> NetworkConfig:
        for alias in self.sensors:
            if not CLUSTER_ALIAS.match(alias):
                raise ValueError(
                    f"network.sensors key {alias!r} must match {CLUSTER_ALIAS.pattern}"
                )
        return self


SOURCE_NAME = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
DEFAULT_SOURCE = "default"


class SourceConfig(BaseModel):
    """One connection (ADR-013): a SIEM backend and, optionally, its network-evidence backend."""

    siem: SiemConfig = Field(default_factory=SiemConfig)
    network: NetworkConfig = Field(default_factory=NetworkConfig)


class EnvironmentConfig(BaseModel):
    """A named set of sources; ``primary`` defaults to the first one."""

    sources: list[str] = Field(min_length=1)
    primary: str | None = None


@dataclass(frozen=True)
class ResolvedEnvironment:
    name: str
    sources: tuple[str, ...]
    primary: str


class LlmConfig(BaseModel):
    """OpenAI-compatible endpoint (LiteLLM in front of vLLM, or anything that speaks the API)."""

    base_url: str = "http://127.0.0.1:4000/v1"
    api_key: SecretStr | None = None
    #: TLS to the model endpoint: trust only this CA when set; never disable in production
    verify_tls: bool = True
    ca_path: Path | None = None
    #: model alias per agent role; unknown roles fall back to ``default_model``
    models: dict[str, str] = Field(
        default_factory=lambda: {
            "intake": "ogar-planner",
            "planner": "ogar-planner",
            "worker": "ogar-worker",
            "reporter": "ogar-reporter",
            "extractor": "ogar-extractor",
            "detection_engineer": "ogar-worker",
            "mainagent": "ogar-planner",
        }
    )
    default_model: str = "ogar-worker"
    #: model for /v1/embeddings (hunt memory); None = lexical recall only
    embedding_model: str | None = None
    context_budget: int = 32_000
    max_tokens: int = 8_000  # generous: thinking models spend output tokens on reasoning
    temperature: float = 0.2
    #: total deadline of one chat call (also the per-read timeout); a call is retried once
    timeout_s: float = 300
    #: extra request-body fields per role, passed through verbatim, e.g.
    #: ``{"reporter": {"reasoning_effort": "none"}}`` for thinking models
    role_params: dict[str, dict[str, Any]] = Field(default_factory=dict)

    def params_for(self, role: str) -> dict[str, Any]:
        return dict(self.role_params.get(role, {}))

    def model_for(self, role: str) -> str:
        return self.models.get(role, self.default_model)


class EngineConfig(BaseModel):
    workers: int = 3
    planner_debounce_s: float = 1.0
    max_planner_wakes: int = 6
    #: hard cap on intents per hypothesis (the planner is told when it is reached)
    max_intents_per_hypothesis: int = 2
    max_worker_steps: int = 14
    max_planner_steps: int = 10
    #: missions this process drives at once (API, alert-triage queue); the rest wait with
    #: status ``queued``. Size it to the model endpoint: on one local model every extra
    #: mission slows the others and the chat. ``ogar mission run`` is its own process and
    #: ungated.
    max_concurrent_missions: int = Field(default=2, ge=1, le=64)


class GitlabConfig(BaseModel):
    url: str | None = None  # e.g. https://gitlab.example.internal
    project: str | None = None  # numeric id or "group/rules-repo"
    token: SecretStr | None = None
    target_branch: str = "main"
    verify_tls: bool = True
    ca_path: Path | None = None
    #: detection lifecycle stage -> GitLab label (stages are fixed, label names are yours)
    lifecycle_labels: dict[str, str] = Field(
        default_factory=lambda: {
            "requirements": "DE::Definicja wymagań",
            "build": "DE::Budowa",
            "tuning": "DE::Tuning",
            "runbook": "DE::Opis obsługi",
            "production": "DE::Przeniesienie na produkcję",
        }
    )


class DetectionConfig(BaseModel):
    #: local git repository for rule content (air-gapped kits without GitLab)
    repo_path: Path = Path("var/detections-repo")
    gitlab: GitlabConfig = Field(default_factory=GitlabConfig)
    #: Kibana spaces OGAR may create (disabled) rules in - never a production space
    kibana_spaces_allowlist: list[str] = Field(default_factory=list)
    #: API key with rule-write privileges for those spaces only (separate from the read key)
    kibana_write_api_key: SecretStr | None = None
    suricata_sid_base: int = 9_100_000
    #: how to run `suricata -T` and PCAP replays: docker | binary | none
    suricata_mode: Literal["docker", "binary", "none"] = "none"
    suricata_image: str = "jasonish/suricata:latest"
    suricata_binary: str = "suricata"
    baseline_pcap: Path | None = None
    backtest_days: int = 30


class EmulationHost(BaseModel):
    """A lab machine adversary emulation may run on. Anything not listed here is refused."""

    name: str
    runner: Literal["docker", "ssh"] = "docker"
    #: docker: container name; ssh: user@host
    target: str
    platform: Literal["linux", "windows", "macos"] = "linux"
    #: values the detection should show for this host (host.name, source.ip ...)
    entities: list[str] = Field(default_factory=list)


class EmulationConfig(BaseModel):
    #: allowlist of lab hosts; empty = emulation is impossible
    hosts: list[EmulationHost] = Field(default_factory=list)
    #: Atomic Red Team "atomics" directory from the offline bundle (optional)
    atomics_path: Path | None = None
    command_timeout_s: int = 120
    #: run Atomic tests marked `elevation_required` (off: such tests are refused). Only for a
    #: lab where the emulation account is an administrator on purpose.
    allow_elevation: bool = False
    #: local command run after a test so telemetry reaches the SIEM (lab: replay captured PCAP)
    post_command: list[str] = Field(default_factory=list)
    ssh_options: list[str] = Field(
        default_factory=lambda: ["-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes"]
    )


class ClassificationConfig(BaseModel):
    levels: list[str] = Field(default_factory=lambda: ["JAWNE", "ZASTRZEZONE"])
    default: str = "JAWNE"

    @model_validator(mode="after")
    def _default_in_levels(self) -> ClassificationConfig:
        if self.default not in self.levels:
            raise ValueError(f"classification.default {self.default!r} not in levels")
        return self

    def check(self, value: str) -> str:
        if value not in self.levels:
            raise ValueError(f"unknown classification {value!r}; allowed: {self.levels}")
        return value


def check_directory_transport(
    label: str, url: str, *, start_tls: bool, allow_insecure: bool
) -> None:
    """The TLS rules every directory connection of OGAR follows: ldaps://, or ldap:// with
    StartTLS; plain ldap:// only through the explicit lab switch."""
    scheme = url.split("://", 1)[0].lower()
    if scheme not in ("ldap", "ldaps"):
        raise ValueError(f"{label}.url must start with ldaps:// or ldap://")
    if scheme == "ldap" and not start_tls and not allow_insecure:
        raise ValueError(
            f"{label}: ldap:// without start_tls sends passwords in clear text; use ldaps://, "
            "set start_tls: true, or (lab only) allow_insecure: true"
        )


class LdapConfig(BaseModel):
    """Sign-in against an LDAP directory or Active Directory (ADR-019). Roles come from group
    membership; a user in none of the mapped groups cannot sign in."""

    #: ``ldaps://host:636`` (preferred) or ``ldap://host:389`` with ``start_tls``
    url: str
    start_tls: bool = False
    #: CA bundle that signed the directory's certificate; None = the system trust store
    ca_file: Path | None = None
    #: lab only: allow ``ldap://`` without StartTLS (passwords cross the network in clear text)
    allow_insecure: bool = False
    timeout_s: float = 5.0
    #: direct bind: the user's DN built from the login name, e.g.
    #: ``uid={username},ou=people,dc=example,dc=internal`` or ``{username}@example.internal`` (AD)
    user_dn_template: str | None = None
    #: search-then-bind (when DNs cannot be derived): a read-only service account ...
    bind_dn: str | None = None
    bind_password: SecretStr | None = None
    #: ... and where and how to find the user
    user_search_base: str | None = None
    user_filter: str = "(sAMAccountName={username})"
    #: attribute of the user entry that lists group DNs
    group_attribute: str = "memberOf"
    #: how group membership is read. ``memberof``: the attribute above (direct groups only).
    #: ``token_groups``: Active Directory's computed ``tokenGroups`` - nested groups and the
    #: primary group count too; role_groups may then also name a group by SID (``S-1-5-21-...``),
    #: which is the way to map a group of another domain of the forest.
    group_resolution: Literal["memberof", "token_groups"] = "memberof"
    #: role -> group DNs granting it; the highest matching role wins
    role_groups: dict[Literal["viewer", "analyst", "lead", "admin"], list[str]] = Field(
        default_factory=dict
    )

    @model_validator(mode="after")
    def _check(self) -> LdapConfig:
        check_directory_transport(
            "api.ldap", self.url, start_tls=self.start_tls, allow_insecure=self.allow_insecure
        )
        direct = self.user_dn_template is not None
        search = self.user_search_base is not None
        if direct == search:
            raise ValueError(
                "api.ldap: set exactly one of user_dn_template (direct bind) or "
                "user_search_base (search, then bind)"
            )
        if direct and "{username}" not in (self.user_dn_template or ""):
            raise ValueError("api.ldap.user_dn_template must contain {username}")
        if search and "{username}" not in self.user_filter:
            raise ValueError("api.ldap.user_filter must contain {username}")
        if not any(self.role_groups.values()):
            raise ValueError("api.ldap.role_groups maps no group to any role: nobody could sign in")
        return self


DIRECTORY_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_ENV_DIRECTORY_KEYS = {"bind_password"}


class DirectoryInventoryConfig(BaseModel):
    """One Active Directory / LDAP domain whose computer objects feed the host inventory
    (ADR-011). Read-only: the service account needs read access to computer objects and nothing
    else. One entry per domain of a forest, each pointing at a controller of THAT domain."""

    #: label of this directory in the inventory (origin of each host) and for ``--directory``
    name: str
    url: str
    start_tls: bool = False
    #: CA bundle that signed the directory's certificate; None = the system trust store
    ca_file: Path | None = None
    #: lab only: allow ``ldap://`` without StartTLS (the service password crosses in clear text)
    allow_insecure: bool = False
    timeout_s: float = Field(default=10.0, gt=0, le=300)
    bind_dn: str
    #: also from ``OGAR_INVENTORY__DIRECTORIES__<index>__BIND_PASSWORD``
    bind_password: SecretStr
    #: where the computer objects are searched, e.g. ``dc=corp,dc=example,dc=internal``
    base_dn: str
    #: computers whose lastLogonTimestamp is older are stale: reported, not expected hosts
    stale_days: int = Field(default=90, ge=1, le=3650)

    @model_validator(mode="after")
    def _check(self) -> DirectoryInventoryConfig:
        label = f"inventory.directories[{self.name}]"
        if not DIRECTORY_NAME.fullmatch(self.name):
            raise ValueError(f"{label}: name must match {DIRECTORY_NAME.pattern}")
        check_directory_transport(
            label, self.url, start_tls=self.start_tls, allow_insecure=self.allow_insecure
        )
        if not self.bind_dn.strip() or not self.base_dn.strip():
            raise ValueError(f"{label}: bind_dn and base_dn are required")
        if not self.bind_password.get_secret_value():
            raise ValueError(
                f"{label}: bind_password is empty (an empty password would be an anonymous bind); "
                "set it in the file or in OGAR_INVENTORY__DIRECTORIES__<index>__BIND_PASSWORD"
            )
        return self


class InventoryConfig(BaseModel):
    directories: list[DirectoryInventoryConfig] = Field(default_factory=list)

    @field_validator("directories", mode="before")
    @classmethod
    def _env_view(cls, value: Any) -> Any:
        """``OGAR_INVENTORY__DIRECTORIES__0__BIND_PASSWORD`` reaches the environment-only view of
        the settings as ``{"0": {"bind_password": ...}}``: ``load_settings`` applies it to the
        file's list by index, so here it is only recognised and set aside."""
        if isinstance(value, dict):
            if all(
                str(k).isdigit() and isinstance(v, dict) and set(v) <= _ENV_DIRECTORY_KEYS
                for k, v in value.items()
            ):
                return []
            raise ValueError("inventory.directories must be a list")
        return value

    @model_validator(mode="after")
    def _unique(self) -> InventoryConfig:
        names = [d.name.lower() for d in self.directories]
        if len(set(names)) != len(names):
            raise ValueError("inventory.directories: names must be unique")
        return self


class ApiConfig(BaseModel):
    host: str = "127.0.0.1"
    port: int = 8787
    #: token = every request needs a bearer token with a role (an API token from `ogar user add`
    #: or a session from /api/login); none = trusted localhost only
    auth: Literal["token", "none"] = "token"
    #: an action request (publish a rule, run an emulation) can only be APPROVED by a human other
    #: than its requester; rejecting one's own request (withdrawing it) stays allowed. Under
    #: ``auth: none`` everybody is the same pseudo-user, so the rule cannot hold there: it is
    #: skipped (see :attr:`four_eyes`) and the API and the UI say so.
    require_second_approver: bool = True
    #: lifetime of a signed-in session
    session_hours: float = Field(default=12.0, gt=0, le=24 * 30)
    #: optional directory sign-in next to local accounts
    ldap: LdapConfig | None = None
    #: further directories, chosen by the suffix of the login name: ``jon@north.example.internal``
    #: goes to ``ldap_realms["north.example.internal"]``, a name without a known suffix to
    #: ``ldap``. One entry per domain of a forest, each pointing at a DC of THAT domain: only a
    #: domain's own controller knows its users' groups (ADR-019).
    ldap_realms: dict[str, LdapConfig] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _realms(self) -> ApiConfig:
        for realm in self.ldap_realms:
            if realm != realm.lower() or not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,62}", realm):
                raise ValueError(
                    f"api.ldap_realms key {realm!r}: a lower-case DNS-style suffix is expected"
                )
        return self

    tls_cert: Path | None = None
    tls_key: Path | None = None

    @property
    def four_eyes(self) -> bool:
        """Is the second-approver rule actually enforced (set, and identities are real)?"""
        return self.require_second_approver and self.auth != "none"


class SecretsConfig(BaseModel):
    """Where the key that encrypts stored source secrets lives (ADR-020). ``OGAR_SECRET_KEY``
    (a Fernet key) wins; otherwise the file, created with mode 0600 on first use. Back the key
    up SEPARATELY from the database: together they are the secrets in clear text."""

    key_path: Path = Path("var/secret.key")
    #: runtime copies of CA certificates of sources defined in the UI
    run_dir: Path = Path("var/run")


class UiConfig(BaseModel):
    #: show classification markings (banner, badges). Off: the field stays in the data with
    #: its default value and in the audit trail, the interface just does not display it.
    classification_marks: bool = False


class KnowledgeConfig(BaseModel):
    #: at mission close the reporter may propose facts about entities that only appeared in
    #: refuted hypotheses; proposals are inert until a human accepts them (ADR-016)
    propose_facts: bool = True
    #: ADR-023: an (entity, technique set) pair that comes back in this many supported findings,
    #: on at least ``recurrence_min_days`` distinct days, gets a fact proposal (never active by
    #: itself; a human decides)
    recurrence_min_findings: int = Field(default=3, ge=2)
    recurrence_min_days: int = Field(default=2, ge=1)


class PlaybooksConfig(BaseModel):
    """Hunt playbooks: analyst-written knowledge the program puts into a worker's prompt."""

    enabled: bool = True
    #: directory of user playbooks (<name>/SKILL.md); a user playbook replaces a bundled one
    path: Path | None = None
    #: how many playbooks one intent's worker may be given
    max_per_intent: int = Field(default=2, ge=0, le=5)


class AlertsConfig(BaseModel):
    """The standing alert-triage queue (``ogar.hunt.alert_queue``)."""

    #: switch for the scheduled run (``ogar alerts run-due``); manual runs always work
    enabled: bool = True
    #: groups whose severity ranks below this are not triaged by the queue; a group without a
    #: severity (sensor alerts have none) is always eligible
    min_severity: Literal["low", "medium", "high", "critical"] = "low"
    #: kinds of alert groups the queue triages by itself. ``log_rule`` (a rule name inside
    #: ordinary logs, such as the tags of a Sysmon configuration) is listed but left to a human:
    #: on a real domain those tags fire on everyday activity.
    auto_kinds: list[Literal["detection_engine", "sensor", "log_rule"]] = [
        "detection_engine",
        "sensor",
    ]
    #: missions the queue may start per call
    max_per_run: int = Field(default=3, ge=1)
    #: missions the queue may start in any rolling 24 hours (counted from groups' ``triaged_at``)
    max_per_day: int = Field(default=20, ge=1)
    #: a triaged group is looked at again only after this many hours AND when newer alerts came
    retriage_hours: int = Field(default=24, ge=1)
    #: first sieve (ADR-026): a group is ``recurring`` (background noise of that host) when it
    #: has at least this many alerts ...
    recurring_min_count: int = Field(default=20, ge=1)
    #: ... spread over at least this many distinct hours of the operation window
    recurring_min_hours: int = Field(default=12, ge=1)
    #: groups of one host whose first alerts come within this many minutes of each other
    #: (chained) form one alert incident: one model run per incident
    incident_window_minutes: int = Field(default=10, ge=1)
    #: an incident spans at most this many minutes from its earliest start
    incident_max_span_minutes: int = Field(default=60, ge=1)
    #: ... and holds at most this many groups (further groups start a new incident)
    incident_max_groups: int = Field(default=12, ge=1)
    #: dispositions the queue's own runs (``alerts triage``, ``run-due``) spend a mission on; a
    #: human can triage any group or incident by hand whatever its disposition
    auto_dispositions: list[
        Literal["emulation", "known_incident", "expected", "recurring", "to_triage"]
    ] = ["to_triage"]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="OGAR_", env_nested_delimiter="__", extra="forbid")

    language: Literal["pl", "en"] = "pl"
    #: default environment (CLI); operations are bound to one environment
    environment: str = "default"
    #: named connections; empty = one source ``default`` built from ``siem`` / ``network``
    sources: dict[str, SourceConfig] = Field(default_factory=dict)
    #: named sets of sources; empty = one environment (``environment``) with every source
    environments: dict[str, EnvironmentConfig] = Field(default_factory=dict)
    api: ApiConfig = Field(default_factory=ApiConfig)
    secrets: SecretsConfig = Field(default_factory=SecretsConfig)
    ui: UiConfig = Field(default_factory=UiConfig)
    database: DatabaseConfig = Field(default_factory=DatabaseConfig)
    evidence: EvidenceConfig = Field(default_factory=EvidenceConfig)
    siem: SiemConfig = Field(default_factory=SiemConfig)
    network: NetworkConfig = Field(default_factory=NetworkConfig)
    llm: LlmConfig = Field(default_factory=LlmConfig)
    engine: EngineConfig = Field(default_factory=EngineConfig)
    detection: DetectionConfig = Field(default_factory=DetectionConfig)
    emulation: EmulationConfig = Field(default_factory=EmulationConfig)
    classification: ClassificationConfig = Field(default_factory=ClassificationConfig)
    knowledge: KnowledgeConfig = Field(default_factory=KnowledgeConfig)
    inventory: InventoryConfig = Field(default_factory=InventoryConfig)
    playbooks: PlaybooksConfig = Field(default_factory=PlaybooksConfig)
    alerts: AlertsConfig = Field(default_factory=AlertsConfig)

    @model_validator(mode="after")
    def _sources_and_environments(self) -> Settings:
        for name in self.sources:
            if not SOURCE_NAME.match(name):
                raise ValueError(f"source name {name!r} must match {SOURCE_NAME.pattern}")
        if DEFAULT_SOURCE in self.sources and self._legacy_set():
            raise ValueError(
                "top-level siem/network already define the source 'default'; "
                "do not also list sources.default"
            )
        known = set(self.source_names())
        for env_name, env in self.environments.items():
            missing = [s for s in env.sources if s not in known]
            if missing:
                raise ValueError(
                    f"environment {env_name!r} references unknown source(s): {', '.join(missing)}"
                )
            if env.primary is not None and env.primary not in env.sources:
                raise ValueError(
                    f"environment {env_name!r}: primary {env.primary!r} is not one of its sources"
                )
        if self.environments and self.environment not in self.environments:
            if "environment" in self.model_fields_set:
                raise ValueError(
                    f"environment {self.environment!r} is not defined under `environments`"
                )
            self.environment = next(iter(self.environments))
        return self

    # ---------------------------------------------------------------- resolved view

    def _legacy_set(self) -> bool:
        return bool({"siem", "network"} & self.model_fields_set)

    def source_names(self) -> list[str]:
        """Configured sources, alphabetical (the order of the YAML mapping does not survive
        the overlay with environment variables, so nothing may depend on it). Top-level
        ``siem`` / ``network`` define the source ``default``; with no ``sources`` at all it
        exists even when they are left at their defaults."""
        names = set(self.sources)
        if not self.sources or self._legacy_set():
            names.add(DEFAULT_SOURCE)
        return sorted(names)

    def source(self, name: str) -> SourceConfig:
        if name in self.sources:
            return self.sources[name]
        if name == DEFAULT_SOURCE and name in self.source_names():
            return SourceConfig(siem=self.siem, network=self.network)
        raise KeyError(f"source {name!r} is not configured")

    def environment_names(self) -> list[str]:
        return list(self.environments) if self.environments else [self.environment]

    def environment_def(self, name: str | None = None) -> ResolvedEnvironment:
        wanted = name or self.environment
        if self.environments:
            if wanted not in self.environments:
                raise KeyError(f"environment {wanted!r} is not configured")
            env = self.environments[wanted]
            return ResolvedEnvironment(wanted, tuple(env.sources), env.primary or env.sources[0])
        if wanted != self.environment:
            raise KeyError(f"environment {wanted!r} is not configured")
        names = self.source_names()
        return ResolvedEnvironment(
            wanted, tuple(names), DEFAULT_SOURCE if DEFAULT_SOURCE in names else names[0]
        )

    def primary_source(self, environment: str | None = None) -> str:
        return self.environment_def(environment).primary


def load_settings(path: Path | None = None) -> Settings:
    """Load settings; environment variables win over the YAML file."""
    cfg_path = path or Path(os.environ.get("OGAR_CONFIG", "config.yaml"))
    data: dict[str, Any] = {}
    if cfg_path.exists():
        loaded = yaml.safe_load(cfg_path.read_text(encoding="utf-8")) or {}
        if not isinstance(loaded, dict):
            raise ValueError(f"{cfg_path}: top level must be a mapping")
        data = loaded
    env = Settings()  # env-only view, used to overlay the file
    overlay = env.model_dump(exclude_unset=True)
    file_sources = data.get("sources")
    if isinstance(file_sources, dict):
        phantom = sorted(set(overlay.get("sources", {})) - set(file_sources))
        if phantom:  # a typo in OGAR_SOURCES__<name>__... must not create a default-URL source
            raise ValueError(
                f"environment variables set secrets for unknown source(s): {', '.join(phantom)}"
            )
    _reject_phantom_sensors(data, overlay)
    if isinstance(overlay.get("inventory"), dict):
        overlay["inventory"].pop("directories", None)  # the file's list; passwords come below
    merged = _deep_merge(data, overlay)
    _apply_directory_env(merged)
    return Settings.model_validate(merged)


_DIRECTORY_PASSWORD_ENV = re.compile(
    r"^OGAR_INVENTORY__DIRECTORIES__(\d+)__BIND_PASSWORD$", re.IGNORECASE
)


def _apply_directory_env(merged: dict[str, Any]) -> None:
    """``OGAR_INVENTORY__DIRECTORIES__<index>__BIND_PASSWORD`` sets the service password of the
    index-th directory of ``inventory.directories`` (the environment wins over the file)."""
    found = {
        int(m.group(1)): value
        for key, value in os.environ.items()
        if (m := _DIRECTORY_PASSWORD_ENV.match(key))
    }
    if not found:
        return
    section = merged.get("inventory")
    entries = section.get("directories") if isinstance(section, dict) else None
    if not isinstance(entries, list):
        raise ValueError(
            "OGAR_INVENTORY__DIRECTORIES__<n>__BIND_PASSWORD is set but the config file has no "
            "inventory.directories list"
        )
    for index, password in sorted(found.items()):
        if index >= len(entries) or not isinstance(entries[index], dict):
            raise ValueError(
                f"OGAR_INVENTORY__DIRECTORIES__{index}__BIND_PASSWORD names directory #{index} "
                f"but the config file lists {len(entries)}"
            )
        entries[index] = {**entries[index], "bind_password": password}


def _reject_phantom_sensors(data: dict[str, Any], overlay: dict[str, Any]) -> None:
    """Environment variables for a sensor the file does not define would create an Arkime at
    the default URL (a typo in ``OGAR_..__SENSORS__<ALIAS>__PASSWORD``): refuse it, unless the
    variables name a ``url`` (then the sensor is declared by the environment, deliberately)."""

    def sensors(tree: Any, *, with_url: bool = False) -> set[str]:
        net = tree.get("network") if isinstance(tree, dict) else None
        found = net.get("sensors") if isinstance(net, dict) else None
        if not isinstance(found, dict):
            return set()
        return {
            a
            for a, cfg in found.items()
            if not with_url or (isinstance(cfg, dict) and "url" in cfg)
        }

    pairs = [
        ("top-level network", sensors(overlay), sensors(data) | sensors(overlay, with_url=True))
    ]
    over_sources = overlay.get("sources") or {}
    raw_sources = data.get("sources")
    file_sources: dict[str, Any] = raw_sources if isinstance(raw_sources, dict) else {}
    for name, tree in over_sources.items():
        declared = sensors(file_sources.get(name)) | sensors(tree, with_url=True)
        pairs.append((f"source {name!r}", sensors(tree), declared))
    for where, from_env, from_file in pairs:
        phantom = sorted(from_env - from_file)
        if phantom:
            raise ValueError(
                f"environment variables set values for unknown sensor(s) of {where}: "
                f"{', '.join(phantom)}"
            )


def _deep_merge(base: dict[str, Any], over: dict[str, Any]) -> dict[str, Any]:
    out = dict(base)
    for key, value in over.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _deep_merge(out[key], value)
        else:
            out[key] = value
    return out


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return load_settings()
