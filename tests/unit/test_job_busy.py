"""A refused queue run is reported as ``code: queue_busy`` with the holder when known."""

from __future__ import annotations

import uuid
from typing import Literal

from ogar.api.jobs import Job, JobRegistry, mark_busy


def _job(kind: str, op: uuid.UUID, status: Literal["running", "done", "failed"] = "running") -> Job:
    return Job(id=uuid.uuid4(), kind=kind, operation_id=op, actor="a", params={}, status=status)


def test_busy_result_names_the_running_queue_job() -> None:
    op, registry = uuid.uuid4(), JobRegistry()
    holder, mine = _job("alert_triage", op), _job("alert_triage", op)
    registry.add(holder)
    registry.add(mine)
    out = mark_busy(mine, {"busy": True}, registry)
    assert out["code"] == "queue_busy" and out["held_by"]["job_id"] == str(holder.id)


def test_busy_without_an_in_process_holder_and_other_results_untouched() -> None:
    op, registry = uuid.uuid4(), JobRegistry()
    mine = _job("alert_sync", op)
    registry.add(mine)
    out = mark_busy(mine, {"busy": True}, registry)
    assert out["code"] == "queue_busy" and out["held_by"] is None
    assert "code" not in mark_busy(mine, {"busy": False}, registry)
    sweep = _job("ioc_sweep", op)
    assert mark_busy(sweep, {"busy": True}, registry) == {"busy": True}
