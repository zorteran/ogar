"""List the computer objects of an Active Directory domain (read-only).

Used by the host inventory (ADR-011): the machines that SHOULD send endpoint telemetry. One
bind with a read-only service account, one paged subtree search for ``(objectCategory=computer)``;
nothing is ever written to the directory. ``ldap3`` is synchronous, so callers run
:func:`read_computers` in a worker thread. The connection helpers are the ones sign-in uses
(:mod:`ogar.backends.directory.ldap`): certificate validation, no referral following, timeouts.
"""

from __future__ import annotations

import math
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from ldap3 import SUBTREE
from ldap3.core.exceptions import LDAPBindError, LDAPException

from ogar.backends.directory.ldap import (
    DirectoryError,
    bind_connection,
    make_server,
)
from ogar.config import DirectoryInventoryConfig

COMPUTER_FILTER = "(objectCategory=computer)"
COMPUTER_ATTRIBUTES = (
    "name",
    "dNSHostName",
    "operatingSystem",
    "userAccountControl",
    "lastLogonTimestamp",
    "primaryGroupID",
    "whenCreated",
)
PAGE_SIZE = 500
MAX_COMPUTERS = 20_000

UAC_ACCOUNTDISABLE = 0x2
UAC_SERVER_TRUST_ACCOUNT = 0x2000
#: primaryGroupID of Domain Controllers and Read-only Domain Controllers
DC_PRIMARY_GROUPS = frozenset({516, 521})

_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=UTC)
#: lastLogonTimestamp "never" values: 0 and the maximum signed 64-bit integer
_FILETIME_NEVER = 0x7FFFFFFFFFFFFFFF


@dataclass(frozen=True)
class DirectoryComputer:
    #: lower-case short name
    name: str
    fqdn: str | None
    os: str | None
    enabled: bool
    is_domain_controller: bool
    last_logon: datetime | None
    created: datetime | None = None


@dataclass(frozen=True)
class ComputerListing:
    computers: list[DirectoryComputer]
    #: the hard cap was hit: more computers exist than were read
    truncated: bool = False


def filetime_to_datetime(value: int) -> datetime | None:
    """Windows FILETIME (100 ns ticks since 1601-01-01 UTC); None for 0 / "never" / garbage."""
    if value <= 0 or value >= _FILETIME_NEVER:
        return None
    try:
        return _FILETIME_EPOCH + timedelta(microseconds=value // 10)
    except OverflowError:
        return None


def _values(raw: Mapping[str, Any], name: str) -> list[Any]:
    for key, value in raw.items():
        if key.lower() == name.lower():
            if value is None:
                return []
            return list(value) if isinstance(value, list | tuple) else [value]
    return []


def _text(raw: Mapping[str, Any], name: str) -> str | None:
    values = _values(raw, name)
    if not values:
        return None
    first = values[0]
    text = first.decode("utf-8", "replace") if isinstance(first, bytes) else str(first)
    return text.strip() or None


def _number(raw: Mapping[str, Any], name: str) -> int | None:
    text = _text(raw, name)
    try:
        return None if text is None else int(text)
    except ValueError:
        return None


def _generalized_time(text: str | None) -> datetime | None:
    if not text:
        return None
    try:
        return datetime.strptime(text.split(".")[0].rstrip("Z"), "%Y%m%d%H%M%S").replace(tzinfo=UTC)
    except ValueError:
        return None


def computer_from_attributes(raw: Mapping[str, Any]) -> DirectoryComputer | None:
    """One computer from an entry's raw attributes (bytes, str or int values, any key case);
    None when the entry has no usable name."""
    fqdn = (_text(raw, "dNSHostName") or "").lower() or None
    name = (_text(raw, "name") or (fqdn or "")).split(".", 1)[0].strip().lower()
    if not name:
        return None
    uac = _number(raw, "userAccountControl") or 0
    primary_group = _number(raw, "primaryGroupID")
    ticks = _number(raw, "lastLogonTimestamp")
    return DirectoryComputer(
        name=name,
        fqdn=fqdn,
        os=_text(raw, "operatingSystem"),
        enabled=not uac & UAC_ACCOUNTDISABLE,
        is_domain_controller=bool(uac & UAC_SERVER_TRUST_ACCOUNT)
        or primary_group in DC_PRIMARY_GROUPS,
        last_logon=None if ticks is None else filetime_to_datetime(ticks),
        created=_generalized_time(_text(raw, "whenCreated")),
    )


def read_computers(
    cfg: DirectoryInventoryConfig,
    *,
    page_size: int = PAGE_SIZE,
    max_computers: int = MAX_COMPUTERS,
) -> ComputerListing:
    """Every computer object under ``cfg.base_dn`` (up to ``max_computers``; then ``truncated``).
    Raises :class:`DirectoryError` when the directory could not be asked. Never writes."""
    timeout = max(1, math.ceil(cfg.timeout_s))
    try:
        server = make_server(cfg.url, start_tls=cfg.start_tls, ca_file=cfg.ca_file, timeout=timeout)
        try:
            conn = bind_connection(
                server,
                cfg.bind_dn,
                cfg.bind_password.get_secret_value(),
                start_tls=cfg.start_tls,
                timeout=timeout,
            )
        except LDAPBindError as exc:
            raise DirectoryError(f"directory {cfg.name}: the service account was refused") from exc
        try:
            found: list[DirectoryComputer] = []
            entries: Iterator[dict[str, Any]] = conn.extend.standard.paged_search(
                cfg.base_dn,
                COMPUTER_FILTER,
                search_scope=SUBTREE,
                attributes=list(COMPUTER_ATTRIBUTES),
                paged_size=page_size,
                generator=True,
            )
            for entry in entries:
                if entry.get("type") != "searchResEntry":
                    continue  # referrals are never followed
                if len(found) >= max_computers:
                    return ComputerListing(found, truncated=True)
                computer = computer_from_attributes(entry.get("raw_attributes") or {})
                if computer is not None:
                    found.append(computer)
            return ComputerListing(found)
        finally:
            conn.unbind()
    except DirectoryError:
        raise
    except LDAPException as exc:
        raise DirectoryError(f"directory {cfg.name} unavailable: {type(exc).__name__}") from exc
    except OSError as exc:
        raise DirectoryError(f"directory {cfg.name} unreachable: {type(exc).__name__}") from exc
    except Exception as exc:
        raise DirectoryError(f"directory {cfg.name} client error: {type(exc).__name__}") from exc
