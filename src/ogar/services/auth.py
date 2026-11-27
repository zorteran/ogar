"""API tokens and roles (RBAC). Only the SHA-256 of a token is stored."""

from __future__ import annotations

import hashlib
import secrets
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ogar.audit import log as audit
from ogar.db.models import ApiTokenRow
from ogar.domain.models import Actor

#: viewer reads; analyst runs hunts and writes notes; lead approves actions and moves phases;
#: admin manages tokens
ROLES = ("viewer", "analyst", "lead", "admin")


class AuthError(Exception):
    pass


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def allows(role: str, needed: str) -> bool:
    return ROLES.index(role) >= ROLES.index(needed)


async def create_token(session: AsyncSession, *, name: str, role: str, actor: Actor) -> str:
    """Create a token and return it. It is shown once and cannot be recovered."""
    if role not in ROLES:
        raise AuthError(f"role must be one of {', '.join(ROLES)}")
    token = "ogar_" + secrets.token_urlsafe(32)
    session.add(ApiTokenRow(name=name, role=role, token_sha256=_hash(token)))
    audit.record(
        session,
        actor=actor,
        action="token.create",
        outcome="ok",
        object_ref=name,
        detail={"role": role},
    )
    await session.flush()
    return token


async def revoke_token(session: AsyncSession, *, name: str, actor: Actor) -> None:
    row = (
        await session.execute(select(ApiTokenRow).where(ApiTokenRow.name == name))
    ).scalar_one_or_none()
    if row is None:
        raise AuthError(f"no token named {name!r}")
    row.revoked = True
    audit.record(session, actor=actor, action="token.revoke", outcome="ok", object_ref=name)


async def authenticate(session: AsyncSession, token: str) -> tuple[Actor, str]:
    """Resolve a bearer token to ``(actor, role)``; raises :class:`AuthError`."""
    row = (
        await session.execute(select(ApiTokenRow).where(ApiTokenRow.token_sha256 == _hash(token)))
    ).scalar_one_or_none()
    if row is not None and not row.revoked:
        row.last_used_at = datetime.now(UTC)
        return Actor(type="human", id=row.name), row.role
    if token.startswith("ogs_"):  # a session from /api/login (ADR-019)
        from ogar.services import accounts  # local import: accounts builds on this module

        identity = await accounts.session_identity(session, token)
        if identity is not None:
            return identity
        raise AuthError("session expired or signed out; sign in again")
    raise AuthError("invalid or revoked token")
