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
