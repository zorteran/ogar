"""Atomic Red Team test definitions: the built-in lab set plus an offline ``atomics`` tree."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field

BUILTIN = Path(__file__).parent / "builtin.yaml"
_ARG = re.compile(r"#\{([A-Za-z0-9_]+)\}")
#: characters that would let an argument value break out of the command it is placed in
_UNSAFE = re.compile(r"[;&|`$<>\n\r\\\"']")
#: a command that retrieves a script or file. A curl/wget whose body is thrown away
#: (``-o /dev/null``) is a beacon, not a download, and is removed before the check.
_FETCH = re.compile(
    r"(?i)("
    r"invoke-webrequest|\biwr\b|invoke-restmethod|\birm\b|"
    r"downloadstring|downloadfile|downloaddata|"
    r"net\.webclient|"
    r"start-bitstransfer|\bbitsadmin\b|"
    r"certutil(?:\.exe)?\s+[^\n;]*-urlcache|"
    r"\bcurl\b|\bwget\b"
    r")"
)
_DISCARDED = re.compile(r"(?i)\b(curl|wget)\b[^\n;|&]*?(?:--output|-o|-O)\s+/dev/null\b[^\n;|&]*")


def _command_fetches(text: str) -> bool:
    """True when ``text`` downloads a script or file. A request that only discards the body
    (the built-in beacon) does not count."""
    if not text:
        return False
    return bool(_FETCH.search(_DISCARDED.sub(" ", text)))


class Dependency(BaseModel):
    """A prerequisite of an atomic test. OGAR only ever shows ``description`` and the check
    command and runs nothing from here: ``get_prereq_command`` usually downloads from the
    internet (air-gap), so it is parsed for completeness and never executed."""

    description: str = ""
    prereq_command: str = ""
    get_prereq_command: str = ""


class AtomicTest(BaseModel):
    technique_id: str
    name: str
    guid: str
    platforms: list[str]
    executor: str
    command: str
    cleanup: str | None = None
    arguments: dict[str, str] = Field(default_factory=dict)  # name -> default
    argument_descriptions: dict[str, str] = Field(default_factory=dict)  # name -> description
    elevation_required: bool = False
    dependencies: list[Dependency] = Field(default_factory=list)
    dependency_executor: str | None = None

    @property
    def has_prerequisites(self) -> bool:
        return bool(self.dependencies)

    @property
    def fetches_remote(self) -> bool:
        """The executor command, which runs after approval, or a prerequisite install step
        downloads a script or file. The install step is never executed; the mark tells the
        approver the lab host will not have that file."""
        if _command_fetches(self.command):
            return True
        return any(_command_fetches(d.get_prereq_command) for d in self.dependencies)

    def render_prerequisites(self, overrides: dict[str, str] | None = None) -> list[dict[str, str]]:
        """What the approver must know the test relies on: each prerequisite's description and
        its check command (arguments rendered; a placeholder without a value stays as written).
        Nothing here is executed; ``get_prereq_command`` is deliberately not included."""
        values = self.arguments | (overrides or {})

        def fill(text: str) -> str:
            return _ARG.sub(lambda m: values.get(m.group(1), m.group(0)), text)

        executor = self.dependency_executor or self.executor
        return [
            {
                "description": fill(d.description).strip(),
                "check": fill(d.prereq_command).strip(),
                "executor": executor,
            }
            for d in self.dependencies
        ]

    def render(self, overrides: dict[str, str] | None = None) -> tuple[str, str | None]:
        """Substitute ``#{arg}`` placeholders. Argument values are restricted to a safe
        character set: the command template is trusted, the values are not."""
        values = self.arguments | (overrides or {})
        for key, value in (overrides or {}).items():
            if key not in self.arguments:
                raise ValueError(f"test has no argument {key!r}")
            if _UNSAFE.search(value):
                raise ValueError(f"argument {key!r} contains shell metacharacters")

        def fill(text: str) -> str:
            missing = [m for m in _ARG.findall(text) if m not in values]
            if missing:
                raise ValueError(f"missing arguments: {missing}")
            return _ARG.sub(lambda m: values[m.group(1)], text)

        return fill(self.command), fill(self.cleanup) if self.cleanup else None


def _parse(documents: list[dict[str, Any]]) -> list[AtomicTest]:
    tests = []
    for doc in documents:
        for raw in doc.get("atomic_tests", []):
            executor = raw.get("executor", {})
            if executor.get("name") == "manual" or not executor.get("command"):
                continue
            tests.append(
                AtomicTest(
                    technique_id=str(doc.get("attack_technique", "")),
                    name=str(raw.get("name", "")),
                    guid=str(raw.get("auto_generated_guid", "")),
                    platforms=list(raw.get("supported_platforms", [])),
                    executor=str(executor.get("name", "sh")),
                    command=str(executor["command"]).strip(),
                    cleanup=(executor.get("cleanup_command") or "").strip() or None,
                    arguments={
                        k: str(v.get("default", ""))
                        for k, v in (raw.get("input_arguments") or {}).items()
                    },
                    argument_descriptions={
                        k: str(v.get("description") or "").strip()
                        for k, v in (raw.get("input_arguments") or {}).items()
                    },
                    elevation_required=bool(executor.get("elevation_required", False)),
                    dependencies=[
                        Dependency(
                            description=str(d.get("description") or "").strip(),
                            prereq_command=str(d.get("prereq_command") or "").strip(),
                            get_prereq_command=str(d.get("get_prereq_command") or "").strip(),
                        )
                        for d in raw.get("dependencies") or []
                        if isinstance(d, dict)
                    ],
                    dependency_executor=(
                        str(raw["dependency_executor_name"])
                        if raw.get("dependency_executor_name")
                        else None
                    ),
                )
            )
    return tests


def load_tests(atomics_path: Path | None = None) -> list[AtomicTest]:
    tests = _parse(yaml.safe_load(BUILTIN.read_text(encoding="utf-8")))
    if atomics_path and atomics_path.is_dir():
        for path in sorted(atomics_path.glob("T*/T*.yaml")):
            try:
                tests += _parse([yaml.safe_load(path.read_text(encoding="utf-8"))])
            except (yaml.YAMLError, KeyError, TypeError):
                continue
    return tests


_CACHE: dict[tuple[str, int], list[AtomicTest]] = {}


def load_tests_cached(atomics_path: Path | None = None) -> list[AtomicTest]:
    """:func:`load_tests`, remembered until the ``atomics`` folder changes (a full Atomic Red
    Team tree takes seconds to parse; the API asks on every keystroke of a search)."""
    mtime = atomics_path.stat().st_mtime_ns if atomics_path and atomics_path.is_dir() else 0
    key = (str(atomics_path), mtime)
    if key not in _CACHE:
        _CACHE.clear()
        _CACHE[key] = load_tests(atomics_path)
    return _CACHE[key]


def find_test(tests: list[AtomicTest], ref: str) -> AtomicTest:
    """By GUID (or its prefix), or by technique id when that is unambiguous."""
    ref = ref.strip().lower()
    by_guid = [t for t in tests if t.guid.lower().startswith(ref)] if len(ref) >= 8 else []
    if len(by_guid) == 1:
        return by_guid[0]
    by_tech = [t for t in tests if t.technique_id.lower() == ref]
    if len(by_tech) == 1:
        return by_tech[0]
    if by_tech:
        options = "; ".join(f"{t.guid[:8]} {t.name}" for t in by_tech[:8])
        raise LookupError(f"{len(by_tech)} tests for {ref.upper()}, pick one by guid: {options}")
    raise LookupError(f"no emulation test matches {ref!r}")
