"""Stage 4: IOC extraction, CTI documents, the extractor, coverage engine and IOC sweep."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select

from ogar.agents.deps import Deps
from ogar.coverage import engine as coverage
from ogar.cti.documents import load_document
from ogar.cti.extract import chunk_text, extract_report
from ogar.cti.ioc import extract_iocs, refang
from ogar.cti.sweep import sweep
from ogar.db.models import AgentStepRow, GraphNodeRow, QueryLedgerRow
from ogar.domain.models import Operation
from ogar.graphs import store
from ogar.graphs.kinds import GLOBAL_SCOPE, ExistingRule, Graph, Ioc, ThreatFocus
from ogar.llm.client import LLMResponse, Message, ScriptedLLM, call
from tests.conftest import ANALYST
from tests.helpers import C2

REPORT = f"""APT Test campaign against the energy sector

APT Test (also tracked as Fancy Test) delivered a Word document with a macro. When opened,
WINWORD.EXE launched powershell.exe with a Base64 encoded command line (T1059.001).

The implant then beaconed to hxxp://cdn-update[.]example[.]test/api/v1/checkin on {C2.replace(".", "[.]")}
every 60 seconds. Payload hash:
9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08
Dropped file: update.exe, config stored in settings.json. Contact: soc@victim-energy.test
The operators also used T9999 (sic) and the legacy technique T1086.
"""


def test_iocs_are_refanged_filtered_and_typed() -> None:
    assert refang("hxxps://evil[.]test and 1.2.3[.]4") == "https://evil.test and 1.2.3.4"
    iocs = {(i.ioc_type, i.value) for i in extract_iocs(REPORT)}
    assert ("url", "http://cdn-update.example.test/api/v1/checkin") in iocs
    assert ("domain", "cdn-update.example.test") in iocs and ("ipv4", C2) in iocs
    assert ("sha256", "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08") in iocs
    assert ("email", "soc@victim-energy.test") in iocs
    values = {v for _, v in iocs}
    # file names, the victim's mail domain and private addresses are not indicators
    assert not values & {
        "update.exe",
        "settings.json",
        "powershell.exe",
        "winword.exe",
        "victim-energy.test",
    }
    assert extract_iocs("internal host 10.1.2.3 and 192.168.0.1, see attack.mitre.org") == []


def test_documents_html_stix_misp_and_pdf(tmp_path: Path) -> None:
    html = tmp_path / "r.html"
    html.write_text("<html><head><title>Evil report</title><script>var x='T1003';</script></head>"
                    "<body><h1>Intro</h1><p>Uses T1059.001 &amp; more</p></body></html>")  # fmt: skip
    doc = load_document(html)
    assert doc.title == "Evil report" and "T1059.001 & more" in doc.text and "T1003" not in doc.text

    stix = tmp_path / "b.json"
    stix.write_text(json.dumps({"type": "bundle", "objects": [
        {"type": "report", "name": "STIX report", "description": "desc"},
        {"type": "attack-pattern", "external_references": [{"source_name": "mitre-attack", "external_id": "T1059"}]},
        {"type": "intrusion-set", "name": "APT Test"},
        {"type": "indicator", "pattern": "[domain-name:value = 'evil.test'] OR [file:hashes.'SHA-256' = 'ab']", "valid_until": "2027-01-01"},
    ]}))  # fmt: skip
    doc = load_document(stix)
    assert doc.title == "STIX report" and doc.structured_techniques == ["T1059"]
    assert doc.structured_actors == ["APT Test"]
    assert {(i.ioc_type, i.value, i.expires) for i in doc.structured_iocs} == {
        ("domain", "evil.test", "2027-01-01"), ("sha256", "ab", "2027-01-01"),
    }  # fmt: skip

    misp = tmp_path / "m.json"
    misp.write_text(json.dumps({"Event": {"info": "MISP event", "Attribute": [
        {"type": "ip-dst", "value": "203.0.113.5"}, {"type": "comment", "value": "x"},
        {"type": "domain", "value": "skip.test", "to_ids": False},
    ], "Galaxy": [{"type": "mitre-attack-pattern", "GalaxyCluster": [{"value": "PowerShell - T1059.001"}]}]}}))  # fmt: skip
    doc = load_document(misp)
    assert [(i.ioc_type, i.value) for i in doc.structured_iocs] == [("ipv4", "203.0.113.5")]
    assert doc.structured_techniques == ["T1059.001"]

    pdf = tmp_path / "r.pdf"
    stream = b"BT /F1 12 Tf 72 720 Td (Adversary used T1059.001 PowerShell) Tj ET"
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
        b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"\nendstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    body = b"%PDF-1.4\n"
    offsets = []
    for i, obj in enumerate(objects, 1):
        offsets.append(len(body))
        body += b"%d 0 obj\n" % i + obj + b"\nendobj\n"
    xref = len(body)
    body += b"xref\n0 6\n0000000000 65535 f \n" + b"".join(b"%010d 00000 n \n" % o for o in offsets)
    body += b"trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % xref
    pdf.write_bytes(body)
    doc = load_document(pdf)
    assert doc.media_type == "application/pdf" and "T1059.001 PowerShell" in doc.text
    with pytest.raises(ValueError):
        (tmp_path / "x.json").write_text("{}")
        load_document(tmp_path / "x.json")


def test_chunking_keeps_paragraphs_and_bounds_size() -> None:
    text = "\n\n".join(f"paragraph {i} " + "x" * 300 for i in range(40))
    chunks = chunk_text(text, size=1000)
    assert all(len(c) <= 1000 for c in chunks) and len(chunks) > 5
    assert "".join(chunks).count("paragraph") == 40
    assert max(len(c) for c in chunk_text("y" * 5000, size=1000)) == 1000


async def test_extractor_validates_ids_names_and_quotes(
    deps: Deps, operation: Operation, tmp_path: Path
) -> None:
    report = tmp_path / "apt-test.txt"
    report.write_text(REPORT)

    def script(messages: list[Message], tools: list[dict[str, Any]]) -> LLMResponse:
        done = [
            c["function"]["name"]
            for m in messages
            if m["role"] == "assistant"
            for c in m.get("tool_calls", [])
        ]
        steps = [
            call("report_ttp", technique_id="T1059", technique_name="Spearphishing Attachment",
                 quote="delivered a Word document with a macro"),
            call("search_techniques", keywords="command scripting interpreter"),
            call("report_ttp", technique_id="T1059", technique_name="Command and Scripting Interpreter",
                 quote="the adversary ran many scripts everywhere"),
            call("report_ttp", technique_id="T1059", technique_name="Command and Scripting Interpreter",
                 quote="WINWORD.EXE launched   powershell.exe with a Base64 encoded command line"),
            call("report_ttp", technique_id="T4242", technique_name="PowerShell", quote="launched powershell.exe"),
            call("done"),
        ]  # fmt: skip
        return steps[len(done)]

    deps.llm = ScriptedLLM(script)
    result = await extract_report(deps, report, operation=operation, actor=ANALYST)
    llm = deps.llm
    assert isinstance(llm, ScriptedLLM)
    feedback = [m["content"] for m in llm.calls[-1][1] if m["role"] == "tool"]
    assert (
        "T1059 is 'Command and Scripting Interpreter', not 'Spearphishing Attachment'"
        in feedback[0]
    )
    assert "T1059 Command and Scripting Interpreter" in feedback[1]
    assert "not an exact passage" in feedback[2] and feedback[3].startswith("recorded T1059")
    assert (
        "T4242 is not a valid ATT&CK technique" in feedback[4]
        and "T1059.001 PowerShell" in feedback[4]
    )

    assert result.techniques["T1059.001"] == "explicit id in the report"
    assert result.techniques["T1059"].startswith("WINWORD.EXE launched")
    assert sorted(result.techniques) == ["T1059", "T1059.001"]  # T1086 is revoked, T9999 unknown
    assert any("T9999" in r for r in result.rejected) and any("T1086" in r for r in result.rejected)
    assert result.actors == ["G0001"] and len(result.iocs) == 5 and result.llm_used

    async with deps.sessions() as session:
        (node,) = await store.nodes(
            session, graph=Graph.THREAT, scope=GLOBAL_SCOPE, kind="cti_report"
        )
        assert (
            node.props["technique_ids"] == ["T1059", "T1059.001"] and node.props["ioc_count"] == 5
        )
        iocs = await store.nodes(session, graph=Graph.THREAT, scope=GLOBAL_SCOPE, kind="ioc")
        edges = await store.edges_of(session, [node.id])
        kinds = [k for _, dst, k in edges if dst == node.id]
        assert kinds.count("reported_in") == 5 + 2 + 1  # iocs + techniques + actor
        focus = await coverage.get_focus(session, operation.id)
        assert focus.report_ids == [result.report_sha256] and focus.actor_ids == ["G0001"]
        assert (
            await session.execute(select(AgentStepRow).where(AgentStepRow.role == "extractor"))
        ).first()
        # single named actor: its TTPs and indicators are attributed
        actor = await store.find_node(
            session, graph=Graph.THREAT, scope=GLOBAL_SCOPE, kind="actor", dedup_key="G0001"
        )
        assert actor is not None
        actor_edges = await store.edges_of(session, [actor.id])
        assert sum(1 for _, dst, k in actor_edges if k == "indicates" and dst == actor.id) == len(
            iocs
        )

    again = await extract_report(deps, report, operation=operation, actor=ANALYST, use_llm=False)
    assert sorted(again.techniques) == ["T1059.001"] and not again.llm_used
    async with deps.sessions() as session:
        assert (
            len(
                await store.nodes(
                    session, graph=Graph.THREAT, scope=GLOBAL_SCOPE, kind="cti_report"
                )
            )
            == 1
        )


async def _focus(deps: Deps, operation: Operation, **kw: Any) -> None:
    async with deps.sessions() as session, session.begin():
        await store.upsert_node(
            session, graph=Graph.ENV, scope=str(operation.id), kind="threat_focus",
            props=ThreatFocus(**kw), classification="JAWNE", actor=ANALYST,
        )  # fmt: skip


async def test_coverage_matrix_layers_and_mission_proposals(
    deps: Deps, operation: Operation
) -> None:
    await _focus(deps, operation, actor_ids=["G0001"], technique_ids=["T1059"])
    async with deps.sessions() as session, session.begin():
        # the mini bundle has no data components: give the techniques some
        for tid, comps in (("T1059.001", ["Process Creation", "Script Execution"]),
                           ("T1059", ["Network Traffic Flow", "Process Creation", "Cloud Service Metadata"])):  # fmt: skip
            node = await store.find_node(
                session, graph=Graph.THREAT, scope=GLOBAL_SCOPE, kind="technique", dedup_key=tid
            )
            assert node is not None
            node.props = node.props | {"data_sources": comps}
        await store.upsert_node(
            session, graph=Graph.ENV, scope=str(operation.id), kind="existing_rule",
            props=ExistingRule(rule_id="r-9", name="PS rule", enabled=True, technique_ids=["T1059.001"]),
            classification="JAWNE", actor=ANALYST,
        )  # fmt: skip
    mission = await deps.hunt.create_mission(
        operation, title="PS hunt", input_text="x", actor=ANALYST
    )
    await deps.hunt.add_hypothesis(
        mission.id,
        statement="ps",
        technique_ids=["T1059.001"],
        data_sources=["endpoint.events.process"],
        actor=ANALYST,
    )
    async with deps.sessions() as session:
        rows = await coverage.compute(session, operation)
        focus_only = await coverage.compute(session, operation, only_focus=True)
    by = {r.technique_id: r for r in rows}
    ps, parent = by["T1059.001"], by["T1059"]
    assert {r.technique_id for r in focus_only} == {"T1059", "T1059.001"}
    assert "T1086" not in by  # revoked techniques are not part of coverage

    assert (
        ps.host.required and ps.host.available and ps.host.datasets == ["endpoint.events.process"]
    )
    assert ps.host.missing_components == ["Script Execution"] and not ps.network.required
    assert ps.rules == ["PS rule"]  # the discovered rule r-1 is disabled and does not count
    assert ps.result == "testing" and ps.actors == ["APT Test"] and ps.in_focus
    assert parent.network.available and parent.network.sensors == ["sonda-dmz"]
    assert "zeek.connection" in parent.network.datasets
    assert (
        parent.unassessed_components == ["Cloud Service Metadata"] and parent.telemetry_score == 2
    )
    assert "never hunted" in parent.gaps and "no detection rule" in parent.gaps
    assert parent.priority > ps.priority > 0  # nothing covers the parent technique yet

    layers = coverage.navigator_layers(rows, "op-test")
    assert set(layers) == {"telemetry", "rules", "hunts", "gaps"}
    assert (
        layers["telemetry"]["domain"] == "enterprise-attack"
        and layers["telemetry"]["versions"]["layer"] == "4.5"
    )
    tele = {t["techniqueID"]: t for t in layers["telemetry"]["techniques"]}
    assert tele["T1059"]["score"] == 2 and "sonda-dmz" in tele["T1059"]["comment"]
    assert [t["techniqueID"] for t in layers["rules"]["techniques"]] == ["T1059.001"]
    assert [t["techniqueID"] for t in layers["hunts"]["techniques"]] == ["T1059.001"]
    assert {t["techniqueID"] for t in layers["gaps"]["techniques"]} == {"T1059"}
    json.dumps(layers)  # serialisable as-is for ATT&CK Navigator

    proposals = coverage.propose_missions(rows)
    assert [p.technique_id for p in proposals][:1] == ["T1059"]
    assert "zeek.connection" in proposals[0].input_text and "threat focus" in proposals[0].rationale
    ps_proposal = next(p for p in proposals if p.technique_id == "T1059.001")
    assert "used by APT Test" in ps_proposal.rationale


async def test_ioc_sweep_is_deterministic_and_respects_the_ioc_lifecycle(
    deps: Deps, operation: Operation
) -> None:
    async with deps.sessions() as session, session.begin():
        await store.upsert_nodes(
            session, graph=Graph.THREAT, scope=GLOBAL_SCOPE, kind="ioc",
            items=[
                Ioc(ioc_type="ipv4", value=C2),
                Ioc(ioc_type="ipv4", value="198.51.100.200"),
                Ioc(ioc_type="ipv4", value="203.0.113.7", status="false_positive"),
                Ioc(ioc_type="ipv4", value="198.51.100.9", expires="2020-01-01T00:00:00+00:00"),
                Ioc(ioc_type="sha256", value="ab" * 32),
            ],
            classification="JAWNE", actor=ANALYST,
        )  # fmt: skip
    deps.llm = ScriptedLLM([])  # any LLM call would fail: the sweep must not need one
    result = await sweep(deps, operation)
    assert result.swept == 3 and result.skipped_inactive == 2
    assert [(s.value, s.count, s.where) for s in result.sightings] == [
        (C2, 30, "siem:destination.ip")
    ]
    assert any("sha256: no searchable field" in n for n in result.notes)
    async with deps.sessions() as session:
        seen = await store.find_node(
            session, graph=Graph.THREAT, scope=GLOBAL_SCOPE, kind="ioc", dedup_key=f"ipv4:{C2}"
        )
        assert seen is not None and seen.props["sightings"] == 30 and seen.props["last_sighting"]
        ledger = (await session.execute(select(QueryLedgerRow))).scalars().all()
        assert {r.actor for r in ledger if r.language == "esql"} == {"system:ioc-sweep"}
    assert result.mission_id is not None
    import uuid

    snap = await deps.hunt.snapshot(uuid.UUID(result.mission_id))
    (lead,) = snap.of("lead")
    assert (
        C2 in lead.props["text"]
        and snap.mission.status == "closed"
        and snap.mission.input_kind == "ioc_sweep"
    )


def test_hunt_status_credits_only_techniques_a_finding_carries() -> None:
    chain = ["T1110.003", "T1021.002", "T1558.003"]
    findings = [["T1110.003"], ["T1021"]]  # spray exact; the parent of the SMB sub-technique
    f = coverage.hunt_status_for
    assert f("T1110.003", chain, "supported", findings) == "supported"
    assert f("T1021.002", chain, "supported", findings) == "supported"  # finding has the parent
    assert f("T1558.003", chain, "supported", findings) == "inconclusive"
    # a finding on a sub-technique credits the parent id of the hypothesis, never a sibling
    assert f("T1021", ["T1021", "T1110"], "supported", [["T1021.002"]]) == "supported"
    assert f("T1110", ["T1021", "T1110"], "supported", [["T1021.002"]]) == "inconclusive"
    assert f("T1021.001", ["T1021.001", "T1110"], "supported", [["T1021.002"]]) == "inconclusive"
    # no findings at all on a multi-family hypothesis: nothing is evidenced
    assert f("T1110.003", chain, "supported", []) == "inconclusive"


def test_hunt_status_single_family_and_other_statuses_unchanged() -> None:
    f = coverage.hunt_status_for
    assert f("T1059.001", ["T1059.001"], "supported", []) == "supported"
    assert f("T1059.001", ["T1059", "T1059.001"], "supported", [[]]) == "supported"
    for status in ("refuted", "inconclusive", "open", "testing"):
        assert f("T1558.003", ["T1110.003", "T1558.003"], status, [["T1110.003"]]) == status


async def test_coverage_does_not_credit_unevidenced_techniques_of_a_supported_hypothesis(
    deps: Deps, operation: Operation
) -> None:
    mission = await deps.hunt.create_mission(
        operation, title="chain", input_text="x", actor=ANALYST
    )
    node_id, _ = await deps.hunt.add_hypothesis(
        mission.id,
        statement="legacy multi-technique hypothesis",
        technique_ids=["T1059", "T1059.001"],
        data_sources=["endpoint.events.process"],
        actor=ANALYST,
    )
    async with deps.sessions() as session, session.begin():
        node = await session.get(GraphNodeRow, node_id)
        assert node is not None
        # force the legacy shape: two families, supported, finding carries only T1059.001
        node.props = node.props | {"technique_ids": ["T1059.001", "T1021"], "status": "supported"}
        finding = GraphNodeRow(
            graph=Graph.HUNT.value, scope=str(mission.id), kind="finding", dedup_key="f1",
            props={"technique_ids": ["T1059.001"]}, classification="JAWNE",
            mission_id=mission.id, created_by="test",
        )  # fmt: skip
        session.add(finding)
        await session.flush()
        await store.upsert_edges(session, [(finding.id, node.id, "supports")], actor=ANALYST)
    async with deps.sessions() as session:
        rows = {r.technique_id: r for r in await coverage.compute(session, operation)}
    # evidenced by a finding, but no analyst has rated it: not "confirmed"
    assert rows["T1059.001"].hunts == ["chain: supported_unreviewed"]
    assert rows["T1059.001"].result == "supported_unreviewed"
