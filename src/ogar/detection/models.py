"""What the detection engineer proposes (LLM) and what the program derives from it."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator, model_validator

Severity = Literal["low", "medium", "high", "critical"]
RISK = {"low": 21, "medium": 47, "high": 73, "critical": 99}


def clean_evasion_variants(values: list[str]) -> list[str]:
    """Drop blanks. The schema already requires one entry; a whitespace-only entry is not one."""
    cleaned = [" ".join(value.split()) for value in values]
    cleaned = [value for value in cleaned if value]
    if not cleaned:
        raise ValueError("evasion_variants needs at least one concrete bypass")
    return cleaned


class SigmaSpec(BaseModel):
    """Portable form of the rule. Field names are Sigma taxonomy (Image, CommandLine, ...)."""

    product: str = Field(default="windows", description="Sigma logsource product.")
    category: str | None = Field(default=None, description="e.g. process_creation, dns, proxy.")
    service: str | None = Field(default=None, description="e.g. sysmon (instead of category).")
    selection: dict[str, str | list[str]] = Field(
        description="Field (with optional |contains, |endswith modifiers) -> value(s)."
    )


class ElasticRuleSpec(BaseModel):
    name: str = Field(description="Short rule name.")
    description: str = Field(description="What the rule detects and why it matters.")
    language: Literal["esql", "eql"] = Field(description="esql for most rules, eql for sequences.")
    query: str = Field(description="The detection query in that language.")
    severity: Severity
    technique_ids: list[str] = Field(default_factory=list)
    false_positives: list[str] = Field(default_factory=list, description="Known benign causes.")
    triage_steps: list[str] = Field(description="3-6 concrete steps for the analyst.")
    evasion_variants: list[str] = Field(
        min_length=1,
        max_length=8,
        description="At least one concrete way the same behaviour avoids this exact rule.",
    )
    sigma: SigmaSpec | None = Field(default=None, description="Portable Sigma form, if natural.")

    @field_validator("evasion_variants")
    @classmethod
    def _evasion(cls, values: list[str]) -> list[str]:
        return clean_evasion_variants(values)


THRESHOLD_OPS = ("eq", "ne", "gt", "gte", "lt", "lte", "exists", "missing")


class ThresholdFilter(BaseModel):
    """One structured condition (same shape as the ``find_events`` filters), AND-ed with the rest."""

    field: str = Field(description="Exact field name, e.g. 'destination.port'.")
    op: str = Field(
        default="eq",
        description="eq / ne; gt, gte, lt, lte (numbers); exists, missing (no values).",
    )
    values: list[str] = Field(
        default_factory=list,
        max_length=20,
        description="One or more values, any of them matches. IP fields also take a CIDR. "
        "Plain text: no quotes, no wildcards, no escaping.",
    )

    @field_validator("op")
    @classmethod
    def _op_allowed(cls, op: str) -> str:
        if op not in THRESHOLD_OPS:
            raise ValueError(
                f"op '{op}' is not supported in a threshold rule (text matching such as "
                "contains/starts_with/ends_with is case-sensitive in KQL and would not be the "
                f"rule that was tested); use one of: {', '.join(THRESHOLD_OPS)}"
            )
        return op


class ThresholdRuleSpec(BaseModel):
    """A Kibana threshold rule: the model supplies structure, the program writes the KQL."""

    name: str = Field(description="Short rule name.")
    description: str = Field(description="What the rule detects and why it matters.")
    dataset: str = Field(description="event.dataset value, e.g. 'zeek.connection'.")
    filters: list[ThresholdFilter] = Field(
        default_factory=list, max_length=6, description="Conditions; all must hold."
    )
    group_by: list[str] = Field(
        min_length=1, max_length=3, description="Count per value of these fields (e.g. source.ip)."
    )
    min_count: int = Field(ge=1, description="Fire when a group has at least this many events.")
    distinct_field: str | None = Field(
        default=None, description="Optional: count distinct values of this field per group."
    )
    distinct_at_least: int | None = Field(
        default=None, ge=2, description="With distinct_field: minimum distinct values."
    )
    window_minutes: int = Field(
        default=60, ge=5, le=1440, description="Lookback window of the rule in minutes."
    )
    severity: Severity
    technique_ids: list[str] = Field(default_factory=list)
    false_positives: list[str] = Field(default_factory=list, description="Known benign causes.")
    triage_steps: list[str] = Field(description="3-6 concrete steps for the analyst.")
    evasion_variants: list[str] = Field(
        min_length=1,
        max_length=8,
        description="At least one concrete way the same behaviour avoids this exact rule.",
    )

    @field_validator("evasion_variants")
    @classmethod
    def _evasion(cls, values: list[str]) -> list[str]:
        return clean_evasion_variants(values)

    @model_validator(mode="after")
    def _distinct_pair(self) -> ThresholdRuleSpec:
        if (self.distinct_field is None) != (self.distinct_at_least is None):
            raise ValueError("distinct_field and distinct_at_least must be given together")
        if len(set(self.group_by)) != len(self.group_by):
            raise ValueError("group_by fields must be different")
        if self.distinct_field is not None:
            if self.distinct_field in self.group_by:
                raise ValueError("distinct_field must not also be a group_by field")
            if len(self.group_by) > 2:
                raise ValueError("with distinct_field at most 2 group_by fields are allowed")
        return self


class SuricataRuleSpec(BaseModel):
    name: str
    description: str
    rule: str = Field(description="One complete Suricata rule. Use sid:1; rev:1; (reassigned).")
    scope: Literal["indicator", "behaviour"] = Field(
        description=(
            "indicator: the rule pins a specific IP/domain (an IOC rule). behaviour: the rule keys "
            "on content/behaviour and its header uses only any/$HOME_NET/$EXTERNAL_NET variables, "
            "no literal external address."
        )
    )
    severity: Severity
    technique_ids: list[str] = Field(default_factory=list)
    false_positives: list[str] = Field(default_factory=list)
    triage_steps: list[str] = Field(description="3-6 concrete steps for the analyst.")
    evasion_variants: list[str] = Field(
        min_length=1,
        max_length=8,
        description="At least one concrete way the same behaviour avoids this exact rule.",
    )

    @field_validator("evasion_variants")
    @classmethod
    def _evasion(cls, values: list[str]) -> list[str]:
        return clean_evasion_variants(values)


class Backtest(BaseModel):
    window_from: str
    window_to: str
    total_hits: int = 0
    hits_on_finding_entities: int = 0
    other_hits: int = 0
    fp_ratio: float = 0.0
    truncated: bool = False
    fires_on_attack: bool = False
    quiet_on_baseline: bool = False
    by_day: list[tuple[str, int]] = Field(default_factory=list)
    proposed_exclusions: list[str] = Field(default_factory=list)
    ledger_id: str | None = None
    note: str | None = None
    #: matching events the finding's evidence says exist (largest ledger hit count), if known
    known_events: int | None = None


class Validation(BaseModel):
    ok: bool
    checks: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    skipped: list[str] = Field(default_factory=list)
    #: non-blocking observations (e.g. ``low_recall``)
    notes: list[str] = Field(default_factory=list)


class Built(BaseModel):
    """Everything a detection candidate consists of, ready for a rules repository."""

    kind: Literal["elastic", "suricata"]
    slug: str
    files: dict[str, str]  # relative path -> text content
    kibana_rule: dict[str, Any] | None = None
    validation: Validation
    backtest: Backtest
    #: the source (connection) the rule was written and tested for; set by the engineer
    source: str | None = None
