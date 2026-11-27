"""Alert review: detection-engine alerts next to sensor alerts, host alerts without flows."""

from __future__ import annotations

from pathlib import Path

from ogar.backends.memory import MemorySiemBackend
from ogar.db.session import SessionFactory
from ogar.domain.models import Operation
from ogar.evidence.store import FilesystemEvidenceStore
from ogar.hunt import alerts
from ogar.services.query import QueryService
from tests.conftest import sample_indices, ts


def _service(sessions: SessionFactory, tmp_path: Path) -> QueryService:
    indices = sample_indices()
    indices["logs-alerts-default"] = [
        {
            "@timestamp": ts(10 + i),
            "event.dataset": "security.alerts",
            "kibana.alert.rule.name": "LSASS Memory Dump Creation",
            "kibana.alert.rule.threat.technique.id": ["T1003", "T1003.001"],
            "host.name": "castelblack",
            "user.name": "eddard.stark",
            "process.name": "rundll32.exe",
            "process.parent.name": "powershell.exe",
            "process.command_line": "rundll32.exe comsvcs.dll MiniDump 636 lsass.dmp full",
        }
        for i in range(2)
    ]
    # a log rule name in ordinary telemetry: also a "signature", listed after real alerts
    indices["logs-alerts-default"].append(
        {"@timestamp": ts(30), "event.dataset": "windows.sysmon_operational", "rule.name": "T1053"}
    )
    return QueryService(sessions, MemorySiemBackend(indices), FilesystemEvidenceStore(tmp_path))


async def test_detection_engine_alerts_are_listed_first_and_described_by_host(
    sessions: SessionFactory, operation: Operation, tmp_path: Path
) -> None:
    query = _service(sessions, tmp_path)
    names = [name for name, _count in await alerts.list_signatures(query, operation)]
    assert names[0] == "LSASS Memory Dump Creation" and "T1053" in names
    text = await alerts.alert_mission_input(query, operation, "LSASS Memory Dump Creation")
    assert "Alerts in the operation window: 2" in text
    assert "Hosts: castelblack x2" in text and "Accounts: eddard.stark x2" in text
    assert "T1003.001 x2" in text and "comsvcs.dll MiniDump" in text
    # a host alert has no addresses: no flow talk, no community id to pivot on
    assert "Top flows" not in text and "community_id" not in text
    assert "endpoint telemetry of the named hosts" in text
