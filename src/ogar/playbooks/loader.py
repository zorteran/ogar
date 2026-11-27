"""Load hunt playbooks (Agent Skills format: ``<name>/SKILL.md``) from the bundled library and an
optional user directory. A playbook that breaks a rule is rejected with a message naming the file;
loading never raises for content problems, so a bad user playbook cannot break a mission."""

from __future__ import annotations

import json
import logging
import re
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from ogar.agents.worker_tools import EventsArgs, FilterArg
from ogar.playbooks.models import (
    MAX_BODY_CHARS,
    MAX_DESCRIPTION_CHARS,
    MAX_NAME_CHARS,
    MAX_QUERY_BLOCKS,
    Origin,
    Playbook,
    PlaybookError,
    Profile,
    QueryPart,
    TextPart,
)

log = logging.getLogger("ogar.playbooks")

LIBRARY = Path(__file__).parent / "library"
SKILL_FILE = "SKILL.md"

_NAME = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
_TECHNIQUE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
_FENCE = re.compile(r"^```find_events[ \t]*\n(.*?)\n```[ \t]*$", re.DOTALL | re.MULTILINE)
_FENCE_OPEN = re.compile(r"^```find_events", re.MULTILINE)
_HEADING = re.compile(r"^##[ \t]+(.+?)[ \t]*$", re.MULTILINE)
_FRONT = re.compile(r"\A---[ \t]*\n(.*?)\n---[ \t]*(?:\n|\Z)", re.DOTALL)


class _Ogar(BaseModel):
    model_config = ConfigDict(extra="forbid")

    techniques: list[str] = Field(min_length=1)
    datasets: list[str] = Field(min_length=1)
    profile: Profile = "any"


def _problems(exc: ValidationError) -> str:
    return "; ".join(
        f"{'.'.join(str(p) for p in e['loc']) or 'value'}: {e['msg']}" for e in exc.errors()
    )


def _unknown_keys(obj: dict[str, Any]) -> list[str]:
    """Keys the tool's argument model would silently drop (typos like ``value``)."""
    bad = [k for k in obj if k not in EventsArgs.model_fields]
    for i, flt in enumerate(obj.get("filters") or []):
        if isinstance(flt, dict):
            bad += [f"filters[{i}].{k}" for k in flt if k not in FilterArg.model_fields]
    return bad


def parse_playbook(
    text: str, *, dirname: str, path: Path | str, origin: Origin = "bundled"
) -> Playbook:
    """Parse one SKILL.md. Raises :class:`PlaybookError` naming the first broken rule."""

    def fail(message: str) -> PlaybookError:
        return PlaybookError(path, message)

    match = _FRONT.match(text.replace("\r\n", "\n"))
    if match is None:
        raise fail("missing YAML frontmatter (the file must start with a --- block)")
    try:
        front = yaml.safe_load(match.group(1))
    except yaml.YAMLError as exc:
        raise fail(f"frontmatter is not valid YAML: {exc}") from exc
    if not isinstance(front, dict):
        raise fail("frontmatter must be a mapping")
    name, description = front.get("name"), front.get("description")
    if not isinstance(name, str) or not _NAME.match(name) or len(name) > MAX_NAME_CHARS:
        raise fail(f"name must match [a-z0-9-] (max {MAX_NAME_CHARS} characters), got {name!r}")
    if name != dirname:
        raise fail(f"name {name!r} must equal the directory name {dirname!r}")
    if not isinstance(description, str) or not description.strip():
        raise fail("description is required")
    if len(description) > MAX_DESCRIPTION_CHARS:
        raise fail(
            f"description is {len(description)} characters, the limit is {MAX_DESCRIPTION_CHARS}"
        )
    metadata = front.get("metadata")
    raw_ogar = metadata.get("ogar") if isinstance(metadata, dict) else None
    if not isinstance(raw_ogar, dict):
        raise fail("metadata.ogar is required (techniques, datasets, profile)")
    try:
        ogar = _Ogar.model_validate(raw_ogar)
    except ValidationError as exc:
        raise fail(f"metadata.ogar: {_problems(exc)}") from exc
    techniques = [t.strip().upper() for t in ogar.techniques]
    bad = [t for t in techniques if not _TECHNIQUE.match(t)]
    if bad:
        raise fail(f"metadata.ogar.techniques: not an ATT&CK id: {', '.join(bad)}")
    datasets = [d.strip() for d in ogar.datasets]
    if not all(datasets):
        raise fail("metadata.ogar.datasets: empty pattern")

    body = text.replace("\r\n", "\n")[match.end() :].strip()
    if len(body) > MAX_BODY_CHARS:
        raise fail(
            f"body is {len(body)} characters, the limit is {MAX_BODY_CHARS}; "
            "shorten it (it is never truncated for you)"
        )
    headings = list(_HEADING.finditer(body))
    if not headings or headings[0].start() != 0 or headings[0].group(1).lower() != "look for":
        raise fail("the body must start with the section '## Look for'")
    queries_at = next(
        (
            (h.end(), headings[i + 1].start() if i + 1 < len(headings) else len(body))
            for i, h in enumerate(headings)
            if h.group(1).lower() == "queries"
        ),
        None,
    )
    fences = list(_FENCE.finditer(body))
    if len(_FENCE_OPEN.findall(body)) != len(fences):
        raise fail("a find_events block is not closed (needs a closing ``` on its own line)")
    if len(fences) > MAX_QUERY_BLOCKS:
        raise fail(f"{len(fences)} find_events blocks, the limit is {MAX_QUERY_BLOCKS}")
    parts: list[TextPart | QueryPart] = []
    pos = 0
    for n, fence in enumerate(fences, 1):
        if queries_at is None or not queries_at[0] <= fence.start() < queries_at[1]:
            raise fail(f"find_events block {n} is outside the '## Queries' section")
        try:
            raw = json.loads(fence.group(1))
        except json.JSONDecodeError as exc:
            raise fail(f"find_events block {n} is not valid JSON: {exc}") from exc
        if not isinstance(raw, dict):
            raise fail(f"find_events block {n} must be one JSON object")
        unknown = _unknown_keys(raw)
        if unknown:
            raise fail(f"find_events block {n}: unknown key(s) {', '.join(unknown)}")
        try:
            args = EventsArgs.model_validate(raw)
        except ValidationError as exc:
            raise fail(
                f"find_events block {n} is not valid for find_events: {_problems(exc)}"
            ) from exc
        parts.append(TextPart(text=body[pos : fence.start()]))
        parts.append(QueryPart(raw=raw, args=args))
        pos = fence.end()
    parts.append(TextPart(text=body[pos:]))
    return Playbook(
        name=name,
        description=description.strip(),
        techniques=techniques,
        datasets=datasets,
        profile=ogar.profile,
        body=body,
        parts=parts,
        origin=origin,
        path=Path(path),
    )


class LoadResult(BaseModel):
    """Playbooks by name (a user playbook replaced a bundled one of the same name) and the
    problems found while loading."""

    model_config = ConfigDict(arbitrary_types_allowed=True)

    playbooks: list[Playbook] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)


def load_directory(root: Path, origin: Origin) -> tuple[list[Playbook], list[str]]:
    """Every ``<name>/SKILL.md`` under ``root``; a broken one is reported, not raised."""
    found: list[Playbook] = []
    errors: list[str] = []
    if not root.is_dir():
        if origin == "user":
            errors.append(f"{root}: playbook directory does not exist")
        return found, errors
    for entry in sorted(root.iterdir()):
        if not entry.is_dir() or entry.name.startswith((".", "_")):
            continue
        skill = entry / SKILL_FILE
        if not skill.is_file():
            errors.append(f"{entry}: no {SKILL_FILE} in this directory")
            continue
        try:
            found.append(
                parse_playbook(
                    skill.read_text(encoding="utf-8"),
                    dirname=entry.name,
                    path=skill,
                    origin=origin,
                )
            )
        except PlaybookError as exc:
            errors.append(str(exc))
        except (OSError, UnicodeDecodeError) as exc:
            errors.append(f"{skill}: cannot be read: {exc}")
    return found, errors


def _signature(*roots: Path | None) -> tuple[tuple[str, int, int], ...]:
    sig: list[tuple[str, int, int]] = []
    for root in roots:
        if root is None or not root.is_dir():
            continue
        for entry in sorted(root.iterdir()):
            try:
                st = (entry / SKILL_FILE).stat() if entry.is_dir() else None
            except OSError:
                st = None
            sig.append((str(entry), st.st_mtime_ns if st else 0, st.st_size if st else 0))
    return tuple(sig)


_cache: dict[tuple[str, str], tuple[tuple[tuple[str, int, int], ...], LoadResult]] = {}


def load_playbooks(user_path: Path | None = None, *, library: Path | None = None) -> LoadResult:
    """Bundled library plus the optional user directory; same name = the user one wins.
    Cached by file mtime/size, so editing a playbook takes effect on the next load."""
    lib = library or LIBRARY
    key = (str(lib), str(user_path or ""))
    signature = _signature(lib, user_path)
    cached = _cache.get(key)
    if cached is not None and cached[0] == signature:
        return cached[1]
    bundled, errors = load_directory(lib, "bundled")
    by_name = {p.name: p for p in bundled}
    if user_path is not None:
        user, user_errors = load_directory(user_path, "user")
        errors += user_errors
        by_name |= {p.name: p for p in user}
    result = LoadResult(playbooks=sorted(by_name.values(), key=lambda p: p.name), errors=errors)
    for message in errors:
        log.warning("playbook rejected: %s", message)
    _cache[key] = (signature, result)
    return result
