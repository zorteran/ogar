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


_BROADCAST = ipaddress.IPv4Address("255.255.255.255")


def meaningless_address(value: str) -> str | None:
    """Why an address (or the network of a CIDR) can never be what a fact is about: loopback,
    link-local, unspecified, multicast or broadcast. ``None`` for anything else, including text
    that is not an address at all. Applies to proposals only; an analyst may state a fact
    about any address by hand."""
    text = value.strip().strip("[]")
    try:
        addr: ipaddress.IPv4Address | ipaddress.IPv6Address = (
            ipaddress.ip_network(text, strict=False).network_address
            if "/" in text
            else ipaddress.ip_address(text.split("%", 1)[0])  # drop an IPv6 zone id
        )
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if addr.is_loopback:
        return "loopback"
    if addr.is_link_local:
        return "link-local"
    if addr.is_unspecified:
        return "unspecified"
    if addr.is_multicast:
        return "multicast"
    if addr == _BROADCAST:
        return "broadcast"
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
    if kind is SubjectKind.PROCESS:
        return normalise_process(value)
    if kind is SubjectKind.DOMAIN:
        return normalise_domain(value)
    if any(c.isspace() for c in value):
        raise SubjectError(f"host names cannot contain spaces: {value!r}")
    return normalise_host(value)


_PROCESS_FORBIDDEN = re.compile(r'[\s<>:"|?*\x00-\x1f]')
_PROCESS_MAX = 128
_LABEL = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")
#: extensions that make an entity read as a program or script rather than a DNS name
PROCESS_EXTENSIONS = frozenset(
    {"exe", "dll", "scr", "bat", "cmd", "ps1", "psm1", "vbs", "vbe", "js", "jse"}
    | {"wsf", "hta", "msi", "msc", "jar", "lnk"}
)


def normalise_process(value: str) -> str:
    """Lower-cased base name of an executable or script; any directory part is dropped."""
    base = value.strip().replace("\\", "/").rsplit("/", 1)[-1].strip().lower()
    if not base:
        raise SubjectError(f"not a file name (empty after removing the path): {value!r}")
    if len(base) > _PROCESS_MAX:
        raise SubjectError(f"process name longer than {_PROCESS_MAX} characters")
    if _PROCESS_FORBIDDEN.search(base):
        raise SubjectError(f"process names cannot contain spaces or special characters: {value!r}")
    if not any(c.isalnum() for c in base):
        raise SubjectError(f"not a file name: {value!r}")
    return base


def normalise_domain(value: str) -> str:
    """Lower-case DNS name without a trailing dot or ``*.`` prefix; at least two labels."""
    name = value.strip().lower().removeprefix("*.")
    if name.endswith("."):
        name = name[:-1]
    if not name or len(name) > 253:
        raise SubjectError(f"not a domain name: {value!r}")
    labels = name.split(".")
    if len(labels) < 2:
        raise SubjectError(f"a domain needs at least one dot (a bare label is a host): {value!r}")
    if not all(_LABEL.match(label) for label in labels):
        raise SubjectError(f"not a domain name: {value!r}")
    if parse_ip(name) or labels[-1].isdigit():
        raise SubjectError(f"an IP address is not a domain: {value!r}")
    return name


def suggest_kind(entity: str) -> SubjectKind | None:
    """What a finding entity can be stored as, or None when it parses as nothing.

    IP and CIDR first; ``user@dom`` and ``DOM\\user`` are accounts; a path or a name with a
    program/script extension is a process; any other dotted name is a domain; a bare name is a
    host. Used only to *offer* drafts, the analyst decides.
    """
    entity = entity.strip()
    if not entity:
        return None
    if parse_ip(entity):
        return SubjectKind.IP
    if parse_cidr(entity):
        return SubjectKind.CIDR
    extension = entity.rsplit(".", 1)[-1].lower() if "." in entity else ""
    is_path = "/" in entity or "\\" in entity
    kind: SubjectKind
    if "@" in entity:
        kind = SubjectKind.ACCOUNT
    elif is_path and (extension in PROCESS_EXTENSIONS or ":" in entity or "/" in entity):
        kind = SubjectKind.PROCESS
    elif "\\" in entity:
        kind = SubjectKind.ACCOUNT
    elif extension in PROCESS_EXTENSIONS:
        kind = SubjectKind.PROCESS
    elif "." in entity:
        kind = SubjectKind.DOMAIN
    else:
        kind = SubjectKind.HOST
    try:
        normalise_subject(kind, entity)
    except SubjectError:
        return None
    return kind


def compile_process_matcher(names: Collection[str]) -> re.Pattern[str] | None:
    """One alternation over normalised process names: whole-token, case-insensitive.

    The token boundary is "not a name character" on both sides; a trailing dot only counts as
    part of the name when a name character follows it (``inventory.ps1.`` ends a sentence,
    ``inventory.ps1.bak`` is another file).
    """
    if not names:
        return None
    alt = "|".join(re.escape(n) for n in sorted(names, key=len, reverse=True))
    return re.compile(
        rf"(?<![A-Za-z0-9_.-])(?:{alt})(?![A-Za-z0-9_-])(?!\.[A-Za-z0-9_-])", re.IGNORECASE
    )


def compile_domain_matcher(names: Collection[str]) -> re.Pattern[str] | None:
    """One alternation over normalised domains. A match starts at a label boundary (preceded by
    a dot or a non-name character) so ``example.test`` finds ``cdn.example.test`` but not
    ``badexample.test``."""
    if not names:
        return None
    alt = "|".join(re.escape(n) for n in sorted(names, key=len, reverse=True))
    return re.compile(
        rf"(?<![A-Za-z0-9_-])(?:{alt})(?![A-Za-z0-9_-])(?!\.[A-Za-z0-9_-])", re.IGNORECASE
    )


def find_processes(pattern: re.Pattern[str] | None, text: str) -> list[str]:
    """Distinct lower-cased process names of ``pattern`` found in ``text``."""
    if pattern is None:
        return []
    return list(dict.fromkeys(m.group().lower() for m in pattern.finditer(text[:MAX_TEXT])))


def find_domains(pattern: re.Pattern[str] | None, text: str) -> list[str]:
    """Distinct host names in ``text`` that end in one of the pattern's domains (the whole name,
    e.g. ``cdn.example.test`` for the domain ``example.test``)."""
    if pattern is None:
        return []
    text = text[:MAX_TEXT]
    found: dict[str, None] = {}
    for m in pattern.finditer(text):
        start = m.start()
        while start >= 2 and text[start - 1] == ".":  # extend left over whole labels
            k = start - 1
            while k > 0 and text[k - 1] in _NAME_CHARS:
                k -= 1
            if k == start - 1:
                break
            start = k
        found.setdefault(text[start : m.end()].lower())
    return list(found)


_NAME_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")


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
