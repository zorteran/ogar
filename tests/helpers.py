"""Shared test helpers: a beaconing dataset and a scripted LLM that plays every role."""

from __future__ import annotations

import re
from datetime import timedelta
from pathlib import Path
from typing import Any

from ogar.llm.client import LLMResponse, Message, ScriptedLLM, call
from tests.conftest import T0

BUNDLE = Path(__file__).parent / "fixtures" / "attack_mini.json"
C2 = "203.0.113.99"


def beacon_docs() -> list[dict[str, Any]]:
    return [
        {
            "@timestamp": (T0 + timedelta(seconds=60 * i + (i % 3))).isoformat(),
            "event.dataset": "zeek.connection",
            "event.module": "zeek",
            "observer.name": "sonda-dmz",
            "source.ip": "10.0.0.77",
            "destination.ip": C2,
            "destination.port": 443,
            "network.community_id": f"1:b{i}",
        }
        for i in range(30)
    ]


def scripted_team() -> ScriptedLLM:
    """Plays every role from what it is shown - no hidden state, like fresh sessions."""

    def last_tool(messages: list[Message]) -> str:
        return next((m["content"] for m in reversed(messages) if m["role"] == "tool"), "")

    def tools_called(messages: list[Message]) -> list[str]:
        return [
            c["function"]["name"]
            for m in messages
            if m["role"] == "assistant"
            for c in m.get("tool_calls", [])
        ]

    def script(messages: list[Message], tools: list[dict[str, Any]]) -> LLMResponse:
        system, user = messages[0]["content"], messages[1]["content"]
        done = tools_called(messages)
        if system.startswith("You are the intake analyst"):
            if "propose_hypothesis" not in done:
                return call(
                    "propose_hypothesis",
                    statement="If C2 beacons, zeek.connection shows regular connections",
                    technique_ids=["T1059"],
                    data_sources=["zeek.connection"],
                    traffic={"direction": "north-south"},
                )
            # the first "telemetry is missing" claim is sent back once; the repeat is accepted
            if done.count("propose_hypothesis") in (1, 2):
                return call(
                    "propose_hypothesis",
                    statement="If SMB lateral movement happens, zeek.smb shows admin shares",
                    data_sources=[],
                    missing_telemetry="zeek.smb",
                    traffic={"direction": "east-west"},
                )
            return call("done")
        if system.startswith("You are the planner"):
            if "close_mission" in [t["function"]["name"] for t in tools] and done:
                return (
                    call("close_mission", summary="Beaconing confirmed.")
                    if ("conclude_hypothesis" in done)
                    else call("done")
                )
            open_hyp = re.search(r"HYPOTHESIS (\w{8}) \[open\]", user)
            if open_hyp:
                return call(
                    "assign_intent",
                    hypothesis_id=open_hyp.group(1),
                    description="Rank zeek.connection pairs by regularity",
                    profile="network",
                )
            testing = re.search(r"HYPOTHESIS (\w{8}) \[testing\]", user)
            if testing and "FINDING" in user:
                return call(
                    "conclude_hypothesis",
                    hypothesis_id=testing.group(1),
                    verdict="supported",
                    reason="finding recorded",
                )
            return call("done")
        if system.startswith("You are a threat-hunting worker"):
            if not done:
                return call("beacon_stats", dataset="zeek.connection")
            if done[-1] == "beacon_stats":
                ledger = re.search(r"ledger_id: (\w{8})", last_tool(messages))
                assert ledger and C2 in last_tool(messages)
                return call(
                    "record_observation",
                    text=f"10.0.0.77 -> {C2}:443 every ~61 s, 30 connections",
                    ledger_id=ledger.group(1),
                    stance="supports",
                )
            if done[-1] == "record_observation":
                obs = re.search(r"id: (\w{8})", last_tool(messages))
                assert obs, last_tool(messages)
                return call(
                    "record_finding",
                    title=f"Regular beaconing to {C2}",
                    description="Regular outbound connections",
                    severity="high",
                    technique_ids=["T1059"],
                    observation_ids=[obs.group(1)],
                    entities=["10.0.0.77", C2],
                )
            return call("finish", outcome="Beaconing found and recorded.")
        return LLMResponse(content="Summary: beaconing to the C2 address was confirmed.")

    return ScriptedLLM(script)
