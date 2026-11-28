"""ATT&CK mapping of generated rules: each technique under exactly one tactic."""

from __future__ import annotations

from ogar.detection import artifacts

TACTICS = {
    name: {"id": f"TA{i:04d}", "name": name.title()}
    for i, name in enumerate(
        ["initial-access", "persistence", "privilege-escalation", "defense-evasion"]
    )
}
T1078 = {
    "technique_id": "T1078.002",
    "name": "Domain Accounts",
    "parent_name": "Valid Accounts",
    "tactics": ["defense-evasion", "persistence", "initial-access", "privilege-escalation"],
}


def test_technique_listed_under_earliest_kill_chain_tactic() -> None:
    block = artifacts.threat_block([T1078], TACTICS)
    assert [b["tactic"]["name"] for b in block] == ["Initial-Access"]
    (tech,) = block[0]["technique"]
    assert tech["id"] == "T1078" and tech["subtechnique"][0]["id"] == "T1078.002"


def test_named_tactic_wins_when_the_technique_has_it() -> None:
    named = artifacts.threat_block([T1078], TACTICS, preferred_tactic="persistence")
    assert [b["tactic"]["name"] for b in named] == ["Persistence"]


def test_named_tactic_the_technique_lacks_is_ignored() -> None:
    other = artifacts.threat_block([T1078], TACTICS, preferred_tactic="impact")
    assert [b["tactic"]["name"] for b in other] == ["Initial-Access"]
