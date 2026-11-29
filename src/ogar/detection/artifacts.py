"""Deterministic construction of detection artefacts: detection-rules TOML, Sigma, Suricata,
Kibana rule payload and the triage guide. The LLM supplies intent; the program writes files.
"""

from __future__ import annotations

import re
import unicodedata
import uuid
from datetime import UTC, datetime
from typing import Any

import tomli_w
import yaml
from sigma.backends.elasticsearch.elasticsearch_lucene import LuceneBackend
from sigma.exceptions import SigmaError
from sigma.pipelines.elasticsearch.windows import ecs_windows
from sigma.rule import SigmaRule

from ogar.detection.models import (
    RISK,
    ElasticRuleSpec,
    SigmaSpec,
    SuricataRuleSpec,
    ThresholdRuleSpec,
)

ATTACK_URL = "https://attack.mitre.org"


def slugify(name: str) -> str:
    """ASCII file-name slug; diacritics are transliterated (ł -> l, ą -> a ...), not dropped."""
    text = name.lower().replace("ł", "l")
    text = unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode()
    return re.sub(r"[^a-z0-9]+", "_", text).strip("_")[:60] or "rule"


#: Enterprise tactics in kill-chain order (``stealth`` is the newer name of defense evasion)
KILL_CHAIN = (
    "reconnaissance", "resource-development", "initial-access", "execution", "persistence",
    "privilege-escalation", "stealth", "defense-evasion", "credential-access", "discovery",
    "lateral-movement", "collection", "command-and-control", "exfiltration", "impact",
)  # fmt: skip


def primary_tactic(
    tactics: list[str], known: dict[str, Any], preferred: str | None = None
) -> str | None:
    """The one tactic a technique is listed under in a rule: ``preferred`` (a tactic the
    candidate or finding names) when the technique has it, else the earliest in kill-chain
    order. Only tactics present in ``known`` count; None when there is none."""
    usable = [t for t in tactics if t in known]
    if preferred and preferred in usable:
        return preferred
    rank = {name: i for i, name in enumerate(KILL_CHAIN)}
    return min(usable, key=lambda t: (rank.get(t, len(KILL_CHAIN)), t), default=None)


def threat_block(
    techniques: list[dict[str, Any]],
    tactics: dict[str, dict[str, str]],
    preferred_tactic: str | None = None,
) -> list[dict[str, Any]]:
    """ATT&CK mapping in the detection-rules / Kibana shape, from validated technique nodes.

    ``techniques`` are props of threat-graph technique nodes; ``tactics`` maps tactic shortname
    to ``{"id", "name"}``. Sub-techniques are nested under their parent technique. Every
    technique appears under ONE tactic (see :func:`primary_tactic`): listing T1078 under four
    tactics would inflate the rule's coverage.
    """
    by_tactic: dict[str, dict[str, dict[str, Any]]] = {}
    for tech in techniques:
        tid = tech["technique_id"]
        parent_id = tid.split(".")[0]
        shortname = primary_tactic(list(tech.get("tactics") or []), tactics, preferred_tactic)
        if shortname is None:
            continue
        entry = by_tactic.setdefault(shortname, {}).setdefault(
            parent_id,
            {
                "id": parent_id,
                "name": tech["name"] if "." not in tid else tech.get("parent_name", parent_id),
                "reference": f"{ATTACK_URL}/techniques/{parent_id}/",
            },
        )
        if "." in tid:
            entry.setdefault("subtechnique", []).append(
                {
                    "id": tid,
                    "name": tech["name"],
                    "reference": f"{ATTACK_URL}/techniques/{tid.replace('.', '/')}/",
                }
            )
    out = []
    for shortname, techs in sorted(by_tactic.items()):
        tactic = tactics.get(shortname)
        if tactic is None:
            continue
        out.append(
            {
                "framework": "MITRE ATT&CK",
                "tactic": {
                    "id": tactic["id"],
                    "name": tactic["name"],
                    "reference": f"{ATTACK_URL}/tactics/{tactic['id']}/",
                },
                "technique": list(techs.values()),
            }
        )
    return out


def kibana_rule(
    spec: ElasticRuleSpec,
    *,
    rule_id: str,
    index_patterns: list[str],
    threat: list[dict[str, Any]],
    note: str,
) -> dict[str, Any]:
    """Detection Engine API payload. Always created disabled."""
    rule: dict[str, Any] = {
        "rule_id": rule_id,
        "name": spec.name,
        "description": spec.description,
        "type": spec.language,
        "language": spec.language,
        "query": spec.query.strip(),
        "severity": spec.severity,
        "risk_score": RISK[spec.severity],
        "enabled": False,
        "interval": "5m",
        "from": "now-9m",
        "author": ["OGAR"],
        "tags": ["OGAR", "Hunt-derived"],
        "false_positives": spec.false_positives,
        "threat": threat,
        "note": note,
    }
    if spec.language == "eql":
        rule["index"] = index_patterns
    return rule


def kibana_threshold_rule(
    spec: ThresholdRuleSpec,
    *,
    kql: str,
    rule_id: str,
    index_patterns: list[str],
    threat: list[dict[str, Any]],
    note: str,
) -> dict[str, Any]:
    """Detection Engine API payload of a threshold rule (KQL). Always created disabled."""
    cardinality = (
        [{"field": spec.distinct_field, "value": spec.distinct_at_least}]
        if spec.distinct_field and spec.distinct_at_least
        else []
    )
    return {
        "rule_id": rule_id,
        "name": spec.name,
        "description": spec.description,
        "type": "threshold",
        "language": "kuery",
        "query": kql,
        "index": index_patterns,
        "threshold": {
            "field": list(spec.group_by),
            "value": spec.min_count,
            "cardinality": cardinality,
        },
        "severity": spec.severity,
        "risk_score": RISK[spec.severity],
        "enabled": False,
        "interval": "5m",
        "from": f"now-{spec.window_minutes}m",
        "author": ["OGAR"],
        "tags": ["OGAR", "Hunt-derived"],
        "false_positives": spec.false_positives,
        "threat": threat,
        "note": note,
    }


def rule_toml(rule: dict[str, Any]) -> str:
    """The same rule as an ``elastic/detection-rules`` TOML file."""
    today = datetime.now(UTC).strftime("%Y/%m/%d")
    body = {
        k: v for k, v in rule.items() if k not in ("enabled", "interval") and v not in ([], None)
    }
    doc = {
        "metadata": {"creation_date": today, "maturity": "development", "updated_date": today},
        "rule": body,
    }
    return tomli_w.dumps(doc, multiline_strings=True)


def sigma_yaml(
    spec: SigmaSpec, *, title: str, description: str, technique_ids: list[str], level: str
) -> str:
    logsource: dict[str, str] = {"product": spec.product}
    if spec.category:
        logsource["category"] = spec.category
    if spec.service:
        logsource["service"] = spec.service
    doc = {
        "title": title,
        "id": str(uuid.uuid4()),
        "status": "experimental",
        "description": description,
        "author": "OGAR",
        "date": datetime.now(UTC).strftime("%Y-%m-%d"),
        "tags": [f"attack.{t.lower()}" for t in technique_ids],
        "logsource": logsource,
        "detection": {"selection": spec.selection, "condition": "selection"},
        "level": level,
    }
    return yaml.safe_dump(doc, sort_keys=False, allow_unicode=True, width=100)


def validate_sigma(text: str) -> tuple[bool, str]:
    """Parse with pySigma and convert with the Elasticsearch backend; returns (ok, detail)."""
    try:
        rule = SigmaRule.from_yaml(text)
        converted = LuceneBackend(ecs_windows()).convert_rule(rule)
    except (SigmaError, yaml.YAMLError, KeyError, ValueError, TypeError) as exc:
        return False, f"{type(exc).__name__}: {exc}"
    return True, converted[0] if converted else ""


_SID = re.compile(r"\bsid\s*:\s*\d+\s*;")
_REV = re.compile(r"\brev\s*:\s*\d+\s*;")
_MSG = re.compile(r'\bmsg\s*:\s*"([^"]*)"\s*;')
_HEADER = re.compile(
    r"^(alert|drop|pass|reject)\s+\S+\s+\S+\s+\S+\s+(->|<>)\s+\S+\s+\S+\s*\((.*)\)\s*$", re.DOTALL
)


def normalise_suricata(spec: SuricataRuleSpec, sid: int) -> tuple[str, list[str]]:
    """Force action/sid/rev/metadata to house rules; return the rule and structural problems."""
    text = " ".join(spec.rule.split())
    problems: list[str] = []
    match = _HEADER.match(text)
    if match is None:
        return text, [
            "not a single well-formed rule: `alert <proto> <src> <sport> -> <dst> <dport> (...)`"
        ]
    if match.group(1) != "alert":
        problems.append("action must be `alert` (OGAR never drops or rejects traffic)")
        text = "alert" + text[len(match.group(1)) :]
    if not _MSG.search(text):
        problems.append('missing msg:"...";')
    text = _SID.sub("", text)
    text = _REV.sub("", text)
    text = re.sub(r"\s*\)\s*$", "", text).rstrip().rstrip(";") + ";"
    text = f"{text} sid:{sid}; rev:1;)"
    return re.sub(r";\s*;", ";", text), problems


def triage_guide(
    *,
    title: str,
    description: str,
    technique_ids: list[str],
    triage_steps: list[str],
    false_positives: list[str],
    evasion_variants: list[str],
    pivots: list[tuple[str, str]],
    evidence: list[str],
    language: str,
) -> str:
    t = {
        "pl": ("Przewodnik obsługi alertu", "Co wykrywa", "Kroki triage", "Gotowe pivoty",
               "Znane fałszywe alarmy", "Sposoby obejścia", "Dowody z huntu", "brak"),
        "en": ("Triage guide", "What it detects", "Triage steps", "Ready-made pivots",
               "Known false positives", "Bypass variants", "Evidence from the hunt", "none"),
    }[language]  # fmt: skip
    lines = [f"# {t[0]}: {title}", "", f"## {t[1]}", "", description, ""]
    if technique_ids:
        lines += ["ATT&CK: " + ", ".join(technique_ids), ""]
    lines += [f"## {t[2]}", ""] + [f"{i}. {step}" for i, step in enumerate(triage_steps, 1)] + [""]
    lines += [f"## {t[3]}", ""] + [f"- {label}: {target}" for label, target in pivots] + [""]
    lines += [f"## {t[4]}", ""] + ([f"- {fp}" for fp in false_positives] or [f"- {t[7]}"]) + [""]
    lines += [f"## {t[5]}", ""] + [f"- {item}" for item in evasion_variants] + [""]
    lines += [f"## {t[6]}", ""] + [f"- {item}" for item in evidence] + [""]
    return "\n".join(lines)
