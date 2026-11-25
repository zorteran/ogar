"""Prompt loading: one markdown file per role, optional fragments per backend language."""

from __future__ import annotations

from functools import cache
from pathlib import Path

PROMPT_DIR = Path(__file__).parent / "prompts"


@cache
def load(name: str) -> str:
    return (PROMPT_DIR / f"{name}.md").read_text(encoding="utf-8").strip()


def backend_fragment(backend: str, languages: tuple[str, ...]) -> str:
    """Query-language guidance for the backend in use (chosen from its capabilities)."""
    parts = []
    for language in languages:
        path = PROMPT_DIR / "backends" / f"{backend}_{language}.md"
        if path.exists():
            parts.append(path.read_text(encoding="utf-8").strip())
    return "\n\n".join(parts)
