"""Local accounts, directory sign-in and sessions (ADR-019)."""

from __future__ import annotations

from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from pydantic import ValidationError
from sqlalchemy import select, update

from ogar.agents.deps import Deps
from ogar.api.app import app
from ogar.backends.directory import DirectoryError, DirectoryUser
from ogar.backends.directory.ldap import role_for
from ogar.config import ApiConfig, LdapConfig
from ogar.db.models import AuditLogRow, LoginSessionRow
from ogar.db.session import SessionFactory
from ogar.services import accounts, auth
from tests.conftest import ANALYST

PW = "correct horse battery"
GROUPS = {"analyst": ["cn=soc,ou=groups,dc=lab,dc=test"], "admin": ["cn=ogar-admins,ou=groups,dc=lab,dc=test"]}  # fmt: skip
LDAP = LdapConfig(
    url="ldaps://dc.lab.test",
    user_dn_template="uid={username},ou=people,dc=lab,dc=test",
    role_groups=GROUPS,  # type: ignore[arg-type]
)


class FakeDirectory:
    def __init__(self, users: dict[str, tuple[str, tuple[str, ...]]], down: bool = False) -> None:
        self.users, self.down, self.asked = users, down, 0

    def authenticate(self, username: str, password: str) -> DirectoryUser | None:
        self.asked += 1
        if self.down:
            raise DirectoryError("directory unreachable: TimeoutError")
        known = self.users.get(username)
        if known is None or known[0] != password:
            return None
        return DirectoryUser(
            name=username,
            dn=f"uid={username},ou=people,dc=lab,dc=test",
            groups=known[1],
            role=role_for(known[1], GROUPS),
        )


async def _login(sessions: SessionFactory, user: str, pw: str, **kw: Any) -> accounts.Login:
    kw.setdefault("api", ApiConfig())
    kw.setdefault("throttle", accounts.Throttle())
    async with sessions() as session:
        try:
            return await accounts.login(session, username=user, password=pw, **kw)
        finally:
            await session.commit()


async def _create(sessions: SessionFactory, name: str = "anna", role: str = "analyst") -> None:
    async with sessions() as session, session.begin():
        await accounts.create_account(session, name=name, role=role, password=PW, actor=ANALYST)


def test_password_hash_is_salted_and_verifies() -> None:
    a, b = accounts.hash_password(PW), accounts.hash_password(PW)
    assert a != b and a.startswith("scrypt$") and PW not in a
    assert accounts.verify_password(PW, a) and not accounts.verify_password(PW + "x", a)
    assert not accounts.verify_password(PW, "not-a-hash") and not accounts.verify_password(PW, "")


async def test_account_rules(sessions: SessionFactory) -> None:
    await _create(sessions)
    async with sessions() as session:
        for bad in ({"name": "Anna"}, {"name": "x y"}, {"password": "short"}, {"role": "root"}):
            args = {"name": "bob", "role": "viewer", "password": PW, "actor": ANALYST} | bad
            with pytest.raises(auth.AuthError):
                await accounts.create_account(session, **args)  # type: ignore[arg-type]


async def test_local_login_session_and_logout(sessions: SessionFactory) -> None:
    await _create(sessions)
    result = await _login(sessions, "Anna", PW)  # the name is case-insensitive
    assert result.token.startswith("ogs_") and (result.role, result.origin) == ("analyst", "local")
    async with sessions() as session, session.begin():
        actor, role = await auth.authenticate(session, result.token)
        assert (actor.id, role) == ("anna", "analyst")
        stored = (await session.execute(select(LoginSessionRow))).scalar_one()
        assert result.token not in (stored.token_sha256, stored.user_name)  # only the hash
        assert await accounts.logout(session, result.token)
    async with sessions() as session:
        with pytest.raises(auth.AuthError, match="sign in again"):
            await auth.authenticate(session, result.token)


async def test_wrong_password_unknown_user_and_disabled_look_the_same(
    sessions: SessionFactory,
) -> None:
    await _create(sessions)
    messages = set()
    for user, pw in (
        ("anna", "wrong password 123"),
        ("nobody", PW),
        ("bad name!", PW),
        ("anna", ""),
    ):
        with pytest.raises(accounts.LoginError) as err:
            await _login(sessions, user, pw)
        messages.add(str(err.value))
    async with sessions() as session, session.begin():
        await accounts.set_disabled(session, name="anna", disabled=True, actor=ANALYST)
    with pytest.raises(accounts.LoginError) as err:
        await _login(sessions, "anna", PW)
    messages.add(str(err.value))
    assert messages == {"wrong user name or password"}
    async with sessions() as session:
        rows = (
            (await session.execute(select(AuditLogRow).where(AuditLogRow.action == "login.failed")))
            .scalars()
            .all()
        )
        assert len(rows) >= 3 and all(PW not in str(r.detail) for r in rows)


async def test_sessions_end_on_expiry_disable_and_password_change(sessions: SessionFactory) -> None:
    await _create(sessions)
    first = await _login(sessions, "anna", PW)
    async with sessions() as session, session.begin():
        await accounts.set_password(session, name="anna", password=PW + " new", actor=ANALYST)
    async with sessions() as session:
        with pytest.raises(auth.AuthError):
            await auth.authenticate(session, first.token)
    second = await _login(sessions, "anna", PW + " new")
    async with sessions() as session, session.begin():
        await session.execute(
            update(LoginSessionRow)
            .where(LoginSessionRow.revoked.is_(False))
            .values(expires_at=datetime.now(UTC) - timedelta(seconds=1))
        )
    async with sessions() as session:
        with pytest.raises(auth.AuthError):
            await auth.authenticate(session, second.token)


async def test_throttle_locks_a_name_even_for_the_right_password(sessions: SessionFactory) -> None:
    await _create(sessions)
    throttle = accounts.Throttle()
    for _ in range(accounts.MAX_FAILURES):
        with pytest.raises(accounts.LoginError):
            await _login(sessions, "anna", "wrong password 123", throttle=throttle)
    with pytest.raises(accounts.LoginThrottledError):
        await _login(sessions, "anna", PW, throttle=throttle)
    await _login(sessions, "anna", PW)  # another process / after the lock: fine


def test_ldap_config_refuses_unsafe_or_useless_settings() -> None:
    base = {"user_dn_template": "uid={username},dc=x", "role_groups": {"viewer": ["cn=a,dc=x"]}}
    LdapConfig(url="ldaps://dc", **base)  # type: ignore[arg-type]
    LdapConfig(url="ldap://dc", start_tls=True, **base)  # type: ignore[arg-type]
    for bad in (
        {"url": "ldap://dc"} | base,  # clear-text passwords
        {"url": "http://dc"} | base,
        {"url": "ldaps://dc", "role_groups": {}, "user_dn_template": "uid={username},dc=x"},
        {"url": "ldaps://dc", "role_groups": base["role_groups"]},  # neither bind mode
        {
            "url": "ldaps://dc",
            "user_dn_template": "uid=fixed,dc=x",
            "role_groups": base["role_groups"],
        },
    ):
        with pytest.raises(ValidationError):
            LdapConfig(**bad)  # type: ignore[arg-type]


def test_role_from_groups_takes_the_highest_and_ignores_case() -> None:
    assert role_for(("CN=SOC, OU=Groups,DC=lab,DC=test",), GROUPS) == "analyst"
    assert (
        role_for(
            ("cn=soc,ou=groups,dc=lab,dc=test", "cn=ogar-admins,ou=groups,dc=lab,dc=test"), GROUPS
        )
        == "admin"
    )
    assert role_for(("cn=hr,ou=groups,dc=lab,dc=test",), GROUPS) is None


async def test_directory_login_roles_and_precedence(sessions: SessionFactory) -> None:
    api = ApiConfig(ldap=LDAP)
    soc = ("cn=soc,ou=groups,dc=lab,dc=test",)
    directory = FakeDirectory(
        {
            "ewa": (PW, soc),
            "hr": (PW, ("cn=hr,ou=groups,dc=lab,dc=test",)),
            "anna": ("directory pw 1234", soc),
        }
    )
    result = await _login(sessions, "ewa", PW, api=api, directory=directory)
    assert (result.role, result.origin) == ("analyst", "ldap")
    async with sessions() as session, session.begin():
        assert (await auth.authenticate(session, result.token))[1] == "analyst"
    with pytest.raises(accounts.LoginError, match="none of your groups"):
        await _login(sessions, "hr", PW, api=api, directory=directory)
    with pytest.raises(accounts.LoginError, match="wrong user name or password"):
        await _login(sessions, "ewa", "wrong password 123", api=api, directory=directory)
    # a local account decides alone: the directory is not even asked for that name
    await _create(sessions, "anna", "viewer")
    asked = directory.asked
    with pytest.raises(accounts.LoginError):
        await _login(sessions, "anna", "directory pw 1234", api=api, directory=directory)
    assert directory.asked == asked
    assert (await _login(sessions, "anna", PW, api=api, directory=directory)).role == "viewer"


async def test_directory_down_is_not_a_wrong_password(sessions: SessionFactory) -> None:
    api = ApiConfig(ldap=LDAP)
    throttle = accounts.Throttle()
    down = FakeDirectory({}, down=True)
    for _ in range(accounts.MAX_FAILURES + 1):  # does not count towards the lock
        with pytest.raises(accounts.DirectoryUnavailableError):
            await _login(sessions, "ewa", PW, api=api, directory=down, throttle=throttle)
    await _create(sessions, "breakglass", "admin")  # local accounts keep working
    assert (await _login(sessions, "breakglass", PW, api=api, directory=down)).role == "admin"


# ------------------------------------------------------------------ API


@pytest.fixture
async def client(deps: Deps) -> AsyncIterator[httpx.AsyncClient]:
    deps.settings.api.auth = "token"
    app.state.deps = deps
    app.state.tasks = set()
    app.state.login_throttle = None
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://ogar.test"
    ) as http:
        yield http


async def test_api_login_logout(client: httpx.AsyncClient, deps: Deps) -> None:
    await _create(deps.sessions)
    assert (await client.get("/api/operations")).status_code == 401
    bad = await client.post(
        "/api/login", json={"username": "anna", "password": "wrong password 123"}
    )
    assert bad.status_code == 401 and bad.json()["detail"] == "wrong user name or password"
    ok = await client.post("/api/login", json={"username": "anna", "password": PW})
    assert ok.status_code == 200 and ok.json()["role"] == "analyst"
    bearer = {"Authorization": f"Bearer {ok.json()['token']}"}
    assert (await client.get("/api/operations", headers=bearer)).status_code == 200
    who = (await client.get("/api/session", headers=bearer)).json()
    assert who["actor"] == "human:anna" and who["directory"] is False
    assert (await client.post("/api/logout", headers=bearer)).status_code == 204
    assert (await client.get("/api/operations", headers=bearer)).status_code == 401
    for _ in range(accounts.MAX_FAILURES):
        await client.post("/api/login", json={"username": "anna", "password": "wrong password 123"})
    locked = await client.post("/api/login", json={"username": "anna", "password": PW})
    assert locked.status_code == 429


def test_sid_text_decodes_binary_sids_and_rejects_garbage() -> None:
    from ogar.backends.directory.ldap import sid_text

    raw = bytes([1, 5, 0, 0, 0, 0, 0, 5]) + b"".join(
        n.to_bytes(4, "little") for n in (21, 1489895043, 873739770, 2627968538, 513)
    )
    assert sid_text(raw) == "S-1-5-21-1489895043-873739770-2627968538-513"
    assert sid_text(bytes([1, 1, 0, 0, 0, 0, 0, 5, 11, 0, 0, 0])) == "S-1-5-11"
    for bad in (b"", b"\x01\x05", raw[:-1]):
        with pytest.raises(ValueError):
            sid_text(bad)


async def test_login_suffix_picks_the_directory_of_that_domain(sessions: SessionFactory) -> None:
    soc = ("cn=soc,ou=groups,dc=lab,dc=test",)
    root = FakeDirectory({"jon": ("root password 123", soc)})
    north = FakeDirectory({"jon": (PW, ("cn=ogar-admins,ou=groups,dc=lab,dc=test",))})
    api = ApiConfig(ldap=LDAP, ldap_realms={"north.lab.test": LDAP})
    kw: dict[str, Any] = {"api": api, "directory": root, "realms": {"north.lab.test": north}}
    child = await _login(sessions, "Jon@North.Lab.Test", PW, **kw)
    # the realm's directory was asked about the bare name; the session keeps the full one
    assert (child.user, child.role, north.asked, root.asked) == (
        "jon@north.lab.test",
        "admin",
        1,
        0,
    )
    parent = await _login(sessions, "jon", "root password 123", **kw)
    assert (parent.user, parent.role) == ("jon", "analyst")  # same account name, another actor
    with pytest.raises(accounts.LoginError):  # the child's password is not the parent's
        await _login(sessions, "jon", PW, **kw)
    # an unknown suffix is not routed anywhere special: the default directory refuses it
    with pytest.raises(accounts.LoginError):
        await _login(sessions, "jon@elsewhere.test", PW, **kw)


def test_realm_keys_must_be_lower_case_dns_suffixes() -> None:
    ApiConfig(ldap_realms={"north.example.internal": LDAP})
    for bad in ("North.example.internal", "a b", "@x"):
        with pytest.raises(ValidationError):
            ApiConfig(ldap_realms={bad: LDAP})


def _sid(rid: int) -> bytes:
    return bytes([1, 5, 0, 0, 0, 0, 0, 5]) + b"".join(
        n.to_bytes(4, "little") for n in (21, 111, 222, 333, rid)
    )


class _TokenConn:
    """Stands in for a bound ldap3 connection: answers BASE reads of tokenGroups / objectSid."""

    def __init__(self, token: list[int], groups: dict[str, int]) -> None:
        self.token, self.groups, self.response, self.lookups = token, groups, [], 0

    def search(
        self, base: str, _flt: str, search_scope: Any = None, attributes: Any = None
    ) -> None:
        if attributes == ["tokenGroups"]:
            raw = {"tokenGroups": [_sid(r) for r in self.token]}
        else:
            self.lookups += 1
            rid = self.groups.get(base.lower())
            if rid is None:
                from ldap3.core.exceptions import LDAPNoSuchObjectResult

                raise LDAPNoSuchObjectResult("no such object")
            raw = {"objectSid": [_sid(rid)]}
        self.response = [{"type": "searchResEntry", "dn": base, "raw_attributes": raw}]


def test_token_groups_role_by_dn_and_by_sid() -> None:
    from ogar.backends.directory import LdapDirectory

    def directory(role_groups: dict[str, list[str]]) -> LdapDirectory:
        return LdapDirectory(
            LdapConfig(
                url="ldaps://dc.lab.test",
                user_dn_template="{username}@lab.test",
                group_resolution="token_groups",
                role_groups=role_groups,  # type: ignore[arg-type]
            )
        )

    known = {"cn=nested,dc=lab,dc=test": 1200, "cn=domain users,dc=lab,dc=test": 513}
    conn = _TokenConn(token=[513, 1200], groups=known)
    both = directory(
        {"viewer": ["CN=Domain Users,DC=lab,DC=test"], "lead": ["CN=Nested,DC=lab,DC=test"]}
    )
    assert both._token_role(conn, "cn=u,dc=lab,dc=test") == "lead"  # type: ignore[arg-type]
    first = conn.lookups
    assert both._token_role(conn, "cn=u,dc=lab,dc=test") == "lead"  # type: ignore[arg-type]
    assert conn.lookups == first  # group SIDs are resolved once
    # a group named by SID needs no lookup; an unknown DN is skipped, not an error
    by_sid = directory(
        {"admin": ["CN=Gone,DC=lab,DC=test"], "analyst": ["s-1-5-21-111-222-333-1200"]}
    )
    assert by_sid._token_role(conn, "cn=u,dc=lab,dc=test") == "analyst"  # type: ignore[arg-type]
    outsider = _TokenConn(token=[513], groups=known)
    assert (
        directory({"lead": ["CN=Nested,DC=lab,DC=test"]})._token_role(
            outsider, "cn=u,dc=lab,dc=test"
        )
        is None
    )  # type: ignore[arg-type]
