"""Architecture rules that must not erode silently."""

from __future__ import annotations

import ast
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src" / "ogar"


def test_import_linter_contracts_hold() -> None:
    lint = Path(sys.executable).parent / "lint-imports"
    proc = subprocess.run([str(lint)], cwd=ROOT, capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stdout + proc.stderr


def test_only_the_guard_and_discovery_call_backend_execute() -> None:
    """`.execute(` on a backend outside services/query.py bypasses scope, ledger and evidence."""
    allowed = {SRC / "services" / "query.py", SRC / "discovery" / "job.py"}  # job: dry-run probe
    offenders = []
    for path in SRC.rglob("*.py"):
        if path in allowed or "backends" in path.parts:
            continue
        for node in ast.walk(ast.parse(path.read_text())):
            if (
                isinstance(node, ast.Attribute)
                and node.attr in ("execute", "validate")
                and isinstance(node.value, ast.Name | ast.Attribute)
                and "backend" in ast.unparse(node.value).lower()
            ):
                offenders.append(f"{path.relative_to(ROOT)}:{node.lineno}")
    assert offenders == []


def test_no_outbound_network_libraries_outside_backends() -> None:
    """Air-gap: only backends and the (locally configured) LLM client may open connections."""
    offenders = []
    for path in SRC.rglob("*.py"):
        if "backends" in path.parts or "llm" in path.parts or "actuator" in path.parts:
            continue
        for node in ast.walk(ast.parse(path.read_text())):
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module]
            if any(n.split(".")[0] in {"httpx", "requests", "urllib3", "aiohttp"} for n in names):
                offenders.append(str(path.relative_to(ROOT)))
    assert offenders == []
