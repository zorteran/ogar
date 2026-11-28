"""Deterministic secret redaction for text that leaves the evidence store.

Process command lines in endpoint telemetry routinely carry cleartext credentials
(``wmic /password:...``, ``schtasks /RP ...``). Whatever is rendered into an LLM context, and
whatever is written into the hunt graph (observations, findings, summaries), goes through
:func:`redact_secrets` first, so a secret can never reach a report by way of the model. The
evidence store itself keeps raw results untouched (sha256 integrity; analysts may open them).

The patterns are deliberately conservative: a false negative leaves a secret visible, but a
false positive only hides a harmless token, and ``-p VALUE`` (too many unrelated tools) is
intentionally not covered.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

REDACTED = "<redacted>"

#: a value as written on a command line: quoted (may hold spaces) or a bare token
_QUOTED = r"\"[^\"]*\"|'[^']*'"
_BARE = r"[^\s\"]+"
_VAL = rf"(?:{_QUOTED}|{_BARE})"
#: a value that cannot be an option of the same tool
_POSITIONAL = rf"(?:{_QUOTED}|[^\s/\"*][^\s\"]*)"
#: value after ``=`` in config / connection-string style text
_EQ_VAL = r"(?:\"[^\"]*\"|'[^']*'|[^\s;&,\"']+)"


def _p(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE)


#: every pattern has a group ``val`` (the secret); text around it is kept
_RULES: tuple[re.Pattern[str], ...] = (
    # wmic / net / sc style: /password:V  /pass:V  (not msbuild's /p:)
    _p(rf"(?<!\S)/pass(?:word)?:(?P<val>{_VAL})"),
    # schtasks: /RP V
    _p(rf"(?<!\S)/RP\s+(?P<val>{_VAL})"),
    # PowerShell / generic: -Password V, --password V, --password=V, -Password:V
    _p(rf"(?<!\S)--?password(?:\s+|=|:)(?P<val>{_VAL})"),
    # key=value forms
    _p(rf"(?<![\w-])(?:password|passwd|pwd)\s*=\s*(?P<val>{_EQ_VAL})"),
    _p(rf"(?<![\w-])(?:api[_-]?key|access[_-]?token|token)\s*=\s*(?P<val>{_EQ_VAL})"),
    # ConvertTo-SecureString "V" | 'V' | V (after optional switches)
    _p(
        r"ConvertTo-SecureString\s+(?:-(?:AsPlainText|Force)\s+)*(?:-String\s+)?"
        rf"(?P<val>{_QUOTED}|[^\s\"-][^\s\"]*)"
    ),
    # net user NAME V /add (also a password change)
    _p(rf"(?<!\S)net1?(?:\.exe)?\s+user\s+[^\s/]\S*\s+(?P<val>{_POSITIONAL})(?=\s|$)"),
    # net use [Z:] \\host\share V /user:...
    _p(
        r"(?<!\S)net1?(?:\.exe)?\s+use\s+(?:[A-Za-z]:\s+)?\\\\\S+\s+"
        rf"(?P<val>{_POSITIONAL})(?=\s+/user:)"
    ),
    # HTTP headers
    _p(r"Authorization:\s*(?:Bearer|Basic)\s+(?P<val>[^\s\"']+)"),
)

#: ``/P V`` is a password only next to a user switch of the same command line (schtasks, net)
_P_SWITCH = _p(rf"(?<!\S)/P\s+(?P<val>{_VAL})")
_USER_SWITCH = _p(r"(?<!\S)/(?:RU|U)(?:\s|:)")

_NOT_SECRETS = {"*", REDACTED}


def _mask(match: re.Match[str]) -> str:
    val = match.group("val")
    if val in _NOT_SECRETS or val.startswith("$"):  # prompt marker, our own mask, a variable
        return match.group(0)
    start = match.start("val") - match.start()
    return match.group(0)[:start] + REDACTED + match.group(0)[start + len(val) :]


def redact_secrets(text: str) -> str:
    """``text`` with the value of every recognised credential replaced by ``<redacted>``."""
    if not text:
        return text
    out = text
    for rule in _RULES:
        out = rule.sub(_mask, out)

    snapshot = out

    def with_user(match: re.Match[str]) -> str:
        line_start = snapshot.rfind("\n", 0, match.start()) + 1
        if _USER_SWITCH.search(snapshot[line_start : match.start()]):
            return _mask(match)
        return match.group(0)

    return _P_SWITCH.sub(with_user, out)


def redact_value(value: object) -> object:
    """Redact strings inside a JSON-like value (str, list, dict); other types pass through."""
    if isinstance(value, str):
        return redact_secrets(value)
    if isinstance(value, list):
        return [redact_value(v) for v in value]
    if isinstance(value, dict):
        return {k: redact_value(v) for k, v in value.items()}
    return value


#: the step-budget note the agent loop appends to tool results; a model sometimes copies it
#: into the text it stores (an intent outcome), where it is noise
_STEP_SUFFIX = re.compile(
    r"\s*\[\d+ step\(s\) left\](?: Record your conclusions and call the finishing tool NOW\.)?"
)


def strip_loop_artifacts(text: str) -> str:
    """``text`` without the agent loop's ``[N step(s) left]`` bookkeeping."""
    return _STEP_SUFFIX.sub("", text)


def clean_text(text: str) -> str:
    """What may be stored in the hunt graph or shown in a report: no loop bookkeeping, no
    cleartext secrets."""
    return redact_secrets(strip_loop_artifacts(text)).strip()


def clean_entities(entities: Iterable[str]) -> list[str]:
    """Entities as stored or shown: secrets masked; one that is nothing but the mask, or that
    still carries it, is dropped (what is left of it names nothing)."""
    out: list[str] = []
    for entity in entities:
        cleaned = clean_text(entity)
        if cleaned and REDACTED not in cleaned:
            out.append(cleaned)
    return out
