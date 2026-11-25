"""Markdown (the subset OGAR reports use) -> DOCX."""

from __future__ import annotations

import io
import re

from docx import Document
from docx.shared import Pt

_INLINE = re.compile(r"(\*\*[^*]+\*\*|`[^`]+`|\[[^\]]+\]\([^)]+\))")
_LINK = re.compile(r"\[([^\]]+)\]\(([^)]+)\)")


def _runs(paragraph: object, text: str) -> None:
    for part in _INLINE.split(text):
        if not part:
            continue
        if part.startswith("**"):
            paragraph.add_run(part[2:-2]).bold = True  # type: ignore[attr-defined]
        elif part.startswith("`"):
            run = paragraph.add_run(part[1:-1])  # type: ignore[attr-defined]
            run.font.name = "Courier New"
            run.font.size = Pt(9)
        elif (link := _LINK.fullmatch(part)) is not None:
            paragraph.add_run(f"{link.group(1)} ({link.group(2)})")  # type: ignore[attr-defined]
        else:
            paragraph.add_run(part)  # type: ignore[attr-defined]


def markdown_to_docx(markdown: str, *, classification: str | None = None) -> bytes:
    document = Document()
    if classification:
        for section in document.sections:
            section.header.paragraphs[0].text = classification
            section.footer.paragraphs[0].text = classification
    table_rows: list[list[str]] = []

    def flush_table() -> None:
        if not table_rows:
            return
        table = document.add_table(rows=len(table_rows), cols=max(len(r) for r in table_rows))
        table.style = "Table Grid"
        for i, row in enumerate(table_rows):
            for j, cell in enumerate(row):
                paragraph = table.cell(i, j).paragraphs[0]
                _runs(paragraph, cell)
                if i == 0:
                    for run in paragraph.runs:
                        run.bold = True
        table_rows.clear()

    for raw in markdown.splitlines():
        line = raw.rstrip()
        if line.startswith("|"):
            cells = [
                c.strip().replace("\\|", "|") for c in re.split(r"(?<!\\)\|", line.strip()[1:-1])
            ]
            if not all(re.fullmatch(r":?-+:?", c) for c in cells):
                table_rows.append(cells)
            continue
        flush_table()
        heading = re.match(r"^(#{1,4}) (.*)$", line)
        bullet = re.match(r"^(\s*)- (.*)$", line)
        numbered = re.match(r"^\d+\. (.*)$", line)
        if heading:
            document.add_heading(heading.group(2), level=len(heading.group(1)))
        elif bullet:
            style = "List Bullet 2" if len(bullet.group(1)) >= 2 else "List Bullet"
            _runs(document.add_paragraph(style=style), bullet.group(2))
        elif numbered:
            _runs(document.add_paragraph(style="List Number"), numbered.group(1))
        elif line.strip():
            _runs(document.add_paragraph(), line.strip())
    flush_table()
    buffer = io.BytesIO()
    document.save(buffer)
    return buffer.getvalue()
