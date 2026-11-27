"""Local accounts, directory sign-in and login sessions (ADR-019).

Sign-in order: a local account with that name decides alone (so a break-glass admin works when
the directory is down, and a directory user can never shadow a local one); only when no local
account exists is the directory asked. A successful sign-in yields a session token used as a
bearer token exactly like an API token; only its SHA-256 is stored.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import re
import secrets
import time
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Protocol

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from ogar.audit import log as audit
from ogar.backends.directory import DirectoryError, DirectoryUser
from ogar.config import ApiConfig
from ogar.db.models import LoginSessionRow, UserAccountRow
from ogar.domain.models import Actor
from ogar.services.auth import ROLES, AuthError

USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._@-]{0,63}$")
MIN_PASSWORD_CHARS = 12
MAX_PASSWORD_CHARS = 256

# scrypt cost: ~64 MiB and tens of milliseconds per check on current hardware
_N, _R, _P, _DKLEN = 2**16, 8, 1, 32
_MAXMEM = 128 * 1024 * 1024

#: failed attempts per login name before sign-in is refused for a while
MAX_FAILURES = 5
LOCK_SECONDS = 300.0

SYSTEM = Actor(type="system", id="login")


class LoginError(AuthError):
    """Sign-in refused. The message never says whether the name or the password was wrong."""


class LoginThrottledError(LoginError):
    pass


class DirectoryUnavailableError(AuthError):
    """The directory could not be asked; nothing is known about the credentials."""


def normalize_username(name: str) -> str:
    value = name.strip().lower()
    if not USERNAME_RE.match(value):
        raise AuthError(
            "user name: 1-64 characters, letters, digits and . _ @ -, starting with a letter "
            "or digit"
        )
    return value


def check_password_rules(password: str) -> None:
    if not MIN_PASSWORD_CHARS <= len(password) <= MAX_PASSWORD_CHARS:
        raise AuthError(f"password must have {MIN_PASSWORD_CHARS}-{MAX_PASSWORD_CHARS} characters")


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode(), salt=salt, n=_N, r=_R, p=_P, dklen=_DKLEN, maxmem=_MAXMEM
    )
    b64 = base64.b64encode
    return f"scrypt${_N}${_R}${_P}${b64(salt).decode()}${b64(digest).decode()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt_b64, digest_b64 = stored.split("$")
        if scheme != "scrypt":
            return False
        salt, want = base64.b64decode(salt_b64), base64.b64decode(digest_b64)
        got = hashlib.scrypt(
            password.encode(), salt=salt, n=int(n), r=int(r), p=int(p), dklen=len(want),
            maxmem=_MAXMEM,
        )  # fmt: skip
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(got, want)


#: verified when the name is unknown, so "no such user" costs the same time as "wrong password"
_DUMMY_HASH = hash_password(secrets.token_urlsafe(24))


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


# ------------------------------------------------------------------ account management


async def create_account(
    session: AsyncSession, *, name: str, role: str, password: str, actor: Actor
) -> str:
    name = normalize_username(name)
    if role not in ROLES:
        raise AuthError(f"role must be one of {', '.join(ROLES)}")
    check_password_rules(password)
    exists = await session.scalar(select(UserAccountRow.id).where(UserAccountRow.name == name))
    if exists is not None:
        raise AuthError(f"account {name!r} already exists")
    session.add(UserAccountRow(name=name, role=role, password_hash=hash_password(password)))
    audit.record(
        session, actor=actor, action="account.create", outcome="ok", object_ref=name,
        detail={"role": role},
    )  # fmt: skip
    await session.flush()
    return name


async def _account(session: AsyncSession, name: str) -> UserAccountRow:
    row = (
        await session.execute(
            select(UserAccountRow).where(UserAccountRow.name == normalize_username(name))
        )
    ).scalar_one_or_none()
    if row is None:
        raise AuthError(f"no account named {name!r}")
    return row


async def _end_sessions(session: AsyncSession, name: str) -> None:
    await session.execute(
        update(LoginSessionRow)
        .where(LoginSessionRow.user_name == name, LoginSessionRow.origin == "local")
        .values(revoked=True)
    )


async def set_password(session: AsyncSession, *, name: str, password: str, actor: Actor) -> None:
    """New password; every session of the account ends."""
    check_password_rules(password)
    row = await _account(session, name)
    row.password_hash = hash_password(password)
    row.password_changed_at = datetime.now(UTC)
    await _end_sessions(session, row.name)
    audit.record(session, actor=actor, action="account.password", outcome="ok", object_ref=row.name)


async def set_disabled(session: AsyncSession, *, name: str, disabled: bool, actor: Actor) -> None:
    row = await _account(session, name)
    row.disabled = disabled
    if disabled:
        await _end_sessions(session, row.name)
    audit.record(
        session, actor=actor, action="account.disable" if disabled else "account.enable",
        outcome="ok", object_ref=row.name,
    )  # fmt: skip


async def set_role(session: AsyncSession, *, name: str, role: str, actor: Actor) -> None:
    """A role change ends the account's sessions (a session carries the role it was given)."""
    if role not in ROLES:
        raise AuthError(f"role must be one of {', '.join(ROLES)}")
    row = await _account(session, name)
    row.role = role
    await _end_sessions(session, row.name)
    audit.record(
        session, actor=actor, action="account.role", outcome="ok", object_ref=row.name,
        detail={"role": role},
    )  # fmt: skip


async def list_accounts(session: AsyncSession) -> list[UserAccountRow]:
    return list(
        (await session.execute(select(UserAccountRow).order_by(UserAccountRow.name))).scalars()
    )


# ------------------------------------------------------------------ sign-in


@dataclass(frozen=True)
class Login:
    token: str
    user: str
    role: str
    origin: str
    expires_at: datetime


class Throttle:
    """Failed sign-ins per login name, in this process. After ``MAX_FAILURES`` the name is
    refused for ``LOCK_SECONDS`` whatever the password - also the right one, so guessing gains
    nothing by continuing. In memory on purpose: a restart is rarer than an attack is long."""

    def __init__(self) -> None:
        self._failures: dict[str, list[float]] = {}

    def check(self, name: str) -> None:
        now = time.monotonic()
        recent = [t for t in self._failures.get(name, []) if now - t < LOCK_SECONDS]
        self._failures[name] = recent
        if len(recent) >= MAX_FAILURES:
            raise LoginThrottledError("too many failed sign-ins; try again in a few minutes")

    def failed(self, name: str) -> None:
        self._failures.setdefault(name, []).append(time.monotonic())
        if len(self._failures) > 10_000:  # a flood of made-up names must not grow this forever
            self._failures.pop(next(iter(self._failures)))

    def succeeded(self, name: str) -> None:
        self._failures.pop(name, None)


_BAD = "wrong user name or password"


class Directory(Protocol):
    def authenticate(self, username: str, password: str) -> DirectoryUser | None: ...


def _pick_directory(
    name: str, default: Directory | None, realms: Mapping[str, Directory]
) -> tuple[Directory, str] | None:
    """Which directory answers for this login name, and the name to ask it about.

    ``user@suffix`` with a configured suffix goes to that realm's directory as ``user``;
    everything else goes to the default directory unchanged. The session keeps the name as it
    was typed, so the same account name in two domains stays two different actors."""
    user, at, suffix = name.rpartition("@")
    if at and user and suffix in realms:
        return realms[suffix], user
    return (default, name) if default is not None else None


async def login(
    session: AsyncSession,
    *,
    username: str,
    password: str,
    api: ApiConfig,
    throttle: Throttle,
    directory: Directory | None = None,
    realms: Mapping[str, Directory] | None = None,
) -> Login:
    """Verify credentials and open a session. Raises :class:`LoginError` (refused),
    :class:`LoginThrottledError` or :class:`DirectoryUnavailableError`. Audited either way; the
    password is never logged."""
    try:
        name = normalize_username(username)
    except AuthError:
        hash_password("x")  # same cost as a real check
        raise LoginError(_BAD) from None
    throttle.check(name)
    if not password or len(password) > MAX_PASSWORD_CHARS:
        throttle.failed(name)
        raise LoginError(_BAD)

    account = (
        await session.execute(select(UserAccountRow).where(UserAccountRow.name == name))
    ).scalar_one_or_none()
    role: str | None = None
    origin = "local"
    if account is not None:
        ok = await asyncio.to_thread(verify_password, password, account.password_hash)
        if ok and not account.disabled:
            role = account.role
            account.last_login_at = datetime.now(UTC)
    elif (chosen := _pick_directory(name, directory, realms or {})) is not None:
        origin = "ldap"
        asked, ask_as = chosen
        try:
            found = await asyncio.to_thread(asked.authenticate, ask_as, password)
        except DirectoryError as exc:
            audit.record(
                session, actor=SYSTEM, action="login.failed", outcome="directory_unavailable",
                object_ref=name, detail={"origin": "ldap", "reason": str(exc)},
            )  # fmt: skip
            raise DirectoryUnavailableError(
                "the directory cannot be reached; sign in with a local account or try later"
            ) from exc
        if found is not None:
            role = found.role
            if role is None:
                throttle.failed(name)
                audit.record(
                    session, actor=SYSTEM, action="login.failed", outcome="no_role",
                    object_ref=name, detail={"origin": "ldap"},
                )  # fmt: skip
                raise LoginError("signed in, but none of your groups grants access to OGAR")
    else:
        await asyncio.to_thread(verify_password, password, _DUMMY_HASH)

    if role is None:
        throttle.failed(name)
        audit.record(
            session, actor=SYSTEM, action="login.failed", outcome="refused", object_ref=name,
            detail={"origin": origin},
        )  # fmt: skip
        raise LoginError(_BAD)

    throttle.succeeded(name)
    token = "ogs_" + secrets.token_urlsafe(32)
    expires = datetime.now(UTC) + timedelta(hours=api.session_hours)
    session.add(
        LoginSessionRow(
            token_sha256=_token_hash(token), user_name=name, role=role, origin=origin,
            expires_at=expires,
        )
    )  # fmt: skip
    audit.record(
        session, actor=Actor(type="human", id=name), action="login.ok", outcome="ok",
        object_ref=name, detail={"origin": origin, "role": role},
    )  # fmt: skip
    await session.flush()
    return Login(token=token, user=name, role=role, origin=origin, expires_at=expires)


async def session_identity(session: AsyncSession, token: str) -> tuple[Actor, str] | None:
    """``(actor, role)`` of a live session token, else None. A local account that was disabled
    or removed since loses its sessions here too."""
    row = (
        await session.execute(
            select(LoginSessionRow).where(LoginSessionRow.token_sha256 == _token_hash(token))
        )
    ).scalar_one_or_none()
    if row is None or row.revoked:
        return None
    expires = row.expires_at if row.expires_at.tzinfo else row.expires_at.replace(tzinfo=UTC)
    if expires <= datetime.now(UTC):
        return None
    if row.origin == "local":
        account = (
            await session.execute(
                select(UserAccountRow).where(UserAccountRow.name == row.user_name)
            )
        ).scalar_one_or_none()
        if account is None or account.disabled:
            return None
    return Actor(type="human", id=row.user_name), row.role


async def logout(session: AsyncSession, token: str) -> bool:
    row = (
        await session.execute(
            select(LoginSessionRow).where(LoginSessionRow.token_sha256 == _token_hash(token))
        )
    ).scalar_one_or_none()
    if row is None or row.revoked:
        return False
    row.revoked = True
    audit.record(
        session, actor=Actor(type="human", id=row.user_name), action="logout", outcome="ok",
        object_ref=row.user_name,
    )  # fmt: skip
    return True
