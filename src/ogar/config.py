"""Configuration: ``config.yaml`` overlaid with ``OGAR_*`` environment variables.

Secrets (API keys, DB password) are expected in the environment, not in the YAML file.
"""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field, SecretStr, model_validator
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


class SiemConfig(BaseModel):
    backend: Literal["elastic", "memory"] = "elastic"
    elastic: ElasticConfig = Field(default_factory=ElasticConfig)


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


class NetworkConfig(BaseModel):
    backend: Literal["arkime", "memory"] | None = None
    arkime: ArkimeConfig = Field(default_factory=ArkimeConfig)


class LlmConfig(BaseModel):
    """OpenAI-compatible endpoint (LiteLLM in front of vLLM, or anything that speaks the API)."""

    base_url: str = "http://127.0.0.1:4000/v1"
    api_key: SecretStr | None = None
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
    context_budget: int = 32_000
    max_tokens: int = 8_000  # generous: thinking models spend output tokens on reasoning
    temperature: float = 0.2
    timeout_s: int = 600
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
    max_planner_wakes: int = 12
    max_worker_steps: int = 14
    max_planner_steps: int = 10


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


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="OGAR_", env_nested_delimiter="__", extra="forbid")

    language: Literal["pl", "en"] = "pl"
    database: DatabaseConfig = Field(default_factory=DatabaseConfig)
    evidence: EvidenceConfig = Field(default_factory=EvidenceConfig)
    siem: SiemConfig = Field(default_factory=SiemConfig)
    network: NetworkConfig = Field(default_factory=NetworkConfig)
    llm: LlmConfig = Field(default_factory=LlmConfig)
    engine: EngineConfig = Field(default_factory=EngineConfig)
    classification: ClassificationConfig = Field(default_factory=ClassificationConfig)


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
    merged = _deep_merge(data, env.model_dump(exclude_unset=True))
    return Settings.model_validate(merged)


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
