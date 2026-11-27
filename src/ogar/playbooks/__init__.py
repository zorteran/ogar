"""Hunt playbooks: analyst-written hunting knowledge (Agent Skills format) that the program
selects and puts into a worker's prompt. Knowledge only: a playbook never runs anything and
never bypasses the query guard."""

from ogar.playbooks.loader import LoadResult, load_playbooks, parse_playbook
from ogar.playbooks.models import Playbook, PlaybookError
from ogar.playbooks.render import render_playbooks
from ogar.playbooks.select import select

__all__ = [
    "LoadResult",
    "Playbook",
    "PlaybookError",
    "load_playbooks",
    "parse_playbook",
    "render_playbooks",
    "select",
]
