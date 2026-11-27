"""What the detection engineer proposes (LLM) and what the program derives from it."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

Severity = Literal["low", "medium", "high", "critical"]
RISK = {"low": 21, "medium": 47, "high": 73, "critical": 99}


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
    sigma: SigmaSpec | None = Field(default=None, description="Portable Sigma form, if natural.")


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
