"""Run Suricata locally to validate signatures (`suricata -T`) and to replay PCAPs.

Signatures are only ever tested here and proposed as merge requests - never pushed to sensors.
"""

from __future__ import annotations

import asyncio
import json
import tempfile
from pathlib import Path
from typing import Protocol

from ogar.config import DetectionConfig


class SuricataUnavailableError(Exception):
    pass


class SuricataRunner(Protocol):
    async def test_rule(self, rule: str) -> tuple[bool, str]:
        """``suricata -T`` on one rule: (ok, engine output on failure)."""
        ...

    async def replay(self, rule: str, pcap: bytes, sid: int) -> int:
        """Replay a PCAP against one rule; number of alerts for ``sid``."""
        ...


class LocalSuricata:
    """Suricata via Docker (lab, portable kit) or a local binary."""

    def __init__(self, config: DetectionConfig) -> None:
        self._cfg = config

    def _command(self, workdir: Path, args: list[str]) -> list[str]:
        if self._cfg.suricata_mode == "docker":
            return [
                "docker", "run", "--rm", "--network", "none", "--entrypoint", "suricata",
                "-v", f"{workdir}:/work", self._cfg.suricata_image, *args,
            ]  # fmt: skip
        if self._cfg.suricata_mode == "binary":
            return [self._cfg.suricata_binary, *[a.replace("/work", str(workdir)) for a in args]]
        raise SuricataUnavailableError("suricata_mode is 'none'")

    async def _run(self, workdir: Path, args: list[str]) -> tuple[int, str]:
        try:
            proc = await asyncio.create_subprocess_exec(
                *self._command(workdir, args),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
        except FileNotFoundError as exc:
            raise SuricataUnavailableError(str(exc)) from exc
        try:
            out, _ = await asyncio.wait_for(proc.communicate(), timeout=180)
        except TimeoutError as exc:
            proc.kill()
            raise SuricataUnavailableError("suricata timed out") from exc
        return proc.returncode or 0, out.decode(errors="replace")

    async def test_rule(self, rule: str) -> tuple[bool, str]:
        with tempfile.TemporaryDirectory(prefix="ogar-suri-") as tmp:
            work = Path(tmp)
            work.chmod(0o755)
            (work / "test.rules").write_text(rule + "\n", encoding="utf-8")
            code, out = await self._run(work, ["-T", "-S", "/work/test.rules", "-l", "/work"])
        errors = [line for line in out.splitlines() if line.startswith("E:")]
        return code == 0 and not errors, "\n".join(errors or out.splitlines()[-5:])

    async def replay(self, rule: str, pcap: bytes, sid: int) -> int:
        with tempfile.TemporaryDirectory(prefix="ogar-suri-") as tmp:
            work = Path(tmp)
            work.chmod(0o777)
            (work / "test.rules").write_text(rule + "\n", encoding="utf-8")
            (work / "in.pcap").write_bytes(pcap)
            code, out = await self._run(
                work, ["-r", "/work/in.pcap", "-S", "/work/test.rules", "-l", "/work", "-k", "none"]
            )
            eve = work / "eve.json"
            if code != 0 or not eve.exists():
                raise SuricataUnavailableError(f"replay failed: {out[-300:]}")
            count = 0
            for line in eve.read_text(encoding="utf-8", errors="replace").splitlines():
                try:
                    event = json.loads(line)
                except ValueError:
                    continue
                if (
                    event.get("event_type") == "alert"
                    and event.get("alert", {}).get("signature_id") == sid
                ):
                    count += 1
            return count


def make_runner(config: DetectionConfig) -> SuricataRunner | None:
    return None if config.suricata_mode == "none" else LocalSuricata(config)
