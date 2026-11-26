"""Subject normalisation and entity extraction. Pure code: the LLM never decides a match."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Collection
from datetime import UTC, date, datetime, time

from ogar.graphs.kinds import normalise_host
from ogar.knowledge.models import AssetKind, SubjectKind


class SubjectError(ValueError):
    pass


def parse_ip(value: str) -> str | None:
    """Canonical text of an IP address, or None when ``value`` is not one."""
    try:
        return str(ipaddress.ip_address(value.strip().strip("[]")))
    except ValueError:
        return None


def parse_cidr(value: str) -> str | None:
    if "/" not in value:
        return None
    try:
        return str(ipaddress.ip_network(value.strip(), strict=False))
    except ValueError:
        return None


def detect_kind(value: str) -> SubjectKind:
    """Guess what a subject string is: IP, CIDR, account (``DOM\\user`` / ``user@dom``), host."""
    value = value.strip()
    if parse_ip(value):
        return SubjectKind.IP
    if parse_cidr(value):
        return SubjectKind.CIDR
    if "\\" in value or "@" in value:
        return SubjectKind.ACCOUNT
    return SubjectKind.HOST


def normalise_subject(kind: SubjectKind, value: str) -> str:
    value = value.strip()
    if not value:
        raise SubjectError("empty subject")
    if len(value) > 255:
        raise SubjectError("subject longer than 255 characters")
    if kind is SubjectKind.IP:
        found = parse_ip(value)
        if found is None:
            raise SubjectError(f"not an IP address: {value!r}")
        return found
    if kind is SubjectKind.CIDR:
        found = parse_cidr(value)
        if found is None:
            raise SubjectError(f"not a CIDR: {value!r}")
        return found
    if kind is SubjectKind.ACCOUNT:
        return value.lower()
    if any(c.isspace() for c in value):
        raise SubjectError(f"host names cannot contain spaces: {value!r}")
    return normalise_host(value)


def normalise_asset_key(kind: AssetKind, value: str) -> str:
    value = value.strip()
    if not value:
        raise SubjectError("empty asset key")
    if kind is AssetKind.HOST:
        return normalise_subject(SubjectKind.HOST, value)
    if kind is AssetKind.IP:
        return normalise_subject(SubjectKind.IP, value)
    if kind is AssetKind.SUBNET:
        return normalise_subject(SubjectKind.CIDR, value)
    return value.lower()[:255]


def parse_valid_until(
    value: str | datetime | None, *, now: datetime | None = None
) -> datetime | None:
    """``YYYY-MM-DD`` means end of that day (UTC); naive datetimes are taken as UTC."""
    if value is None or value == "":
        return None
    if isinstance(value, str):
        text = value.strip()
        try:
            day = date.fromisoformat(text)
        except ValueError:
            try:
                parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
            except ValueError as exc:
                raise SubjectError(f"invalid date {value!r}; use YYYY-MM-DD") from exc
        else:
            parsed = datetime.combine(day, time(23, 59, 59), tzinfo=UTC)
    else:
        parsed = value
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    if parsed <= (now or datetime.now(UTC)):
        raise SubjectError(f"valid-until {value} is already in the past")
    return parsed


_IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\w|\.\d)")
_IPV6 = re.compile(r"(?<![\w:.])[0-9A-Fa-f:]*:[0-9A-Fa-f:]*:[0-9A-Fa-f:.]*(?![\w:])")
_TOKEN = re.compile(r"[A-Za-z0-9_$][A-Za-z0-9_.\-\\@$]*")
MAX_TEXT = 200_000
MAX_ENTITIES = 60


def extract_entities(
    text: str,
    known_hosts: Collection[str] = (),
    known_accounts: Collection[str] = (),
) -> list[str]:
    """IPs found in ``text`` plus tokens that match a known host (normalised) or account.

    Host names are never guessed: only tokens that equal a name the caller already knows
    (``known_hosts`` holds normalised names) are returned, so ordinary words are not looked up.
    """
    text = text[:MAX_TEXT]
    found: dict[str, None] = {}
    for match in _IPV4.finditer(text):
        ip = parse_ip(match.group())
        if ip:
            found.setdefault(ip)
    for match in _IPV6.finditer(text):
        candidate = match.group().rstrip(":.")
        if candidate.count(":") >= 2 and (ip := parse_ip(candidate)):
            found.setdefault(ip)
    if known_hosts or known_accounts:
        for match in _TOKEN.finditer(text):
            token = match.group().rstrip(".-")
            if len(token) < 2 or parse_ip(token):
                continue
            lower = token.lower()
            if lower in known_accounts or (
                ("\\" not in token and "@" not in token) and normalise_host(lower) in known_hosts
            ):
                found.setdefault(token)
    return list(found)[:MAX_ENTITIES]
