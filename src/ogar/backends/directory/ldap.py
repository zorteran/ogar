"""Verify a login against LDAP / Active Directory and read the user's groups.

What this module does: one bind as the user (the directory checks the password; OGAR never
stores or compares it) and one read of the user's own entry for its group list. It never writes
to the directory. ``ldap3`` is synchronous, so callers run :meth:`LdapDirectory.authenticate`
in a worker thread.

Things that go wrong with LDAP sign-in and are handled here on purpose:
- an EMPTY password makes many servers accept the bind as anonymous ("unauthenticated bind"):
  refused before any network call;
- the login name goes into a DN or a search filter: it is restricted to a safe character set by
  the caller AND escaped here;
- a plain ``ldap://`` connection would carry the password in clear text: the configuration
  refuses it unless StartTLS (or the explicit lab switch) is set.
"""

from __future__ import annotations

import math
import re
import ssl
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ldap3 import BASE, SUBTREE, Connection, Server, Tls
from ldap3.core.exceptions import LDAPBindError, LDAPException, LDAPInvalidCredentialsResult
from ldap3.utils.conv import escape_filter_chars
from ldap3.utils.dn import escape_rdn

from ogar.config import LdapConfig


class DirectoryError(Exception):
    """The directory could not be asked (unreachable, TLS, misconfiguration) - not a wrong
    password. The caller must not treat it as "user unknown"."""


@dataclass(frozen=True)
class DirectoryUser:
    name: str
    dn: str
    groups: tuple[str, ...]
    #: role granted by the directory's ``role_groups``; None = signed in but no access
    role: str | None = None


_ROLE_ORDER = ("admin", "lead", "analyst", "viewer")
_SID_RE = re.compile(r"^S-1-\d+(-\d+)+$", re.IGNORECASE)


def _norm_dn(dn: str) -> str:
    """Case-insensitive DN comparison without whitespace around separators."""
    return ",".join(part.strip() for part in dn.split(",")).lower()


def role_for(groups: tuple[str, ...], role_groups: Mapping[str, list[str]]) -> str | None:
    """Highest role one of whose groups (by DN) the user is in; None = no access."""
    have = {_norm_dn(g) for g in groups}
    for role in _ROLE_ORDER:
        if have & {_norm_dn(g) for g in role_groups.get(role, [])}:
            return role
    return None


def sid_text(raw: bytes) -> str:
    """Binary objectSid / tokenGroups value -> ``S-1-5-21-...``."""
    if len(raw) < 8 or len(raw) != 8 + 4 * raw[1]:
        raise ValueError("not a SID")
    authority = int.from_bytes(raw[2:8], "big")
    subs = [int.from_bytes(raw[8 + 4 * i : 12 + 4 * i], "little") for i in range(raw[1])]
    return "-".join(["S", str(raw[0]), str(authority), *map(str, subs)])


def make_server(url: str, *, start_tls: bool, ca_file: Path | None, timeout: int) -> Server:
    """An ldap3 server object; certificate validation is always on when TLS is."""
    secure = url.lower().startswith("ldaps://") or start_tls
    tls = None
    if secure:
        tls = Tls(
            validate=ssl.CERT_REQUIRED,
            ca_certs_file=str(ca_file) if ca_file else None,
            version=ssl.PROTOCOL_TLS_CLIENT,
        )
    return Server(url, tls=tls, connect_timeout=timeout, get_info="NO_INFO")


def bind_connection(
    server: Server, user: str, password: str, *, start_tls: bool, timeout: int
) -> Connection:
    """A bound read-only connection, or LDAPBindError when the server refuses the credentials.
    Every other failure (network, TLS, protocol) propagates as it is."""
    conn = Connection(
        server,
        user=user,
        password=password,
        receive_timeout=timeout,
        raise_exceptions=True,
        read_only=True,
        auto_bind="NONE",
        # never follow a referral: ldap3 would re-send the credentials to whatever host the
        # server names
        auto_referrals=False,
    )
    conn.open()
    if start_tls:
        conn.start_tls()
    try:
        bound = conn.bind()
    except LDAPInvalidCredentialsResult as exc:
        # how the server says "wrong password" (also: unknown, locked or disabled user)
        raise LDAPBindError("invalid credentials") from exc
    if not bound:
        raise LDAPBindError("bind refused")
    return conn


class LdapDirectory:
    def __init__(self, config: LdapConfig) -> None:
        self._cfg = config
        #: ldap3 packs socket timeouts as whole seconds
        self._timeout = max(1, math.ceil(config.timeout_s))
        #: role-group DN -> SID, resolved once (token_groups mode); a DN that cannot be
        #: resolved is not cached, so a group created later starts working without a restart
        self._group_sids: dict[str, str] = {}

    def _server(self) -> Server:
        cfg = self._cfg
        return make_server(
            cfg.url, start_tls=cfg.start_tls, ca_file=cfg.ca_file, timeout=self._timeout
        )

    def _connect(self, user: str, password: str) -> Connection:
        """A bound connection, or LDAPBindError when the server refuses the credentials.
        Every other failure (network, TLS, protocol) propagates as it is."""
        return bind_connection(
            self._server(),
            user,
            password,
            start_tls=self._cfg.start_tls,
            timeout=self._timeout,
        )

    def _entry(self, conn: Connection, base: str, scope: Any, flt: str) -> tuple[str, list[str]]:
        attr = self._cfg.group_attribute
        conn.search(base, flt, search_scope=scope, attributes=[attr], size_limit=2)
        entries = [e for e in conn.response or [] if e.get("type") == "searchResEntry"]
        if len(entries) != 1:
            raise LookupError(f"{len(entries)} entries")
        values = entries[0].get("attributes", {}).get(attr) or []
        groups = [values] if isinstance(values, str) else [str(v) for v in values]
        return str(entries[0]["dn"]), groups

    def _token_role(self, conn: Connection, user_dn: str) -> str | None:
        """Role from Active Directory's ``tokenGroups``: every group the user is in through
        any chain of nesting, plus the primary group - what ``memberOf`` leaves out. The
        attribute is computed by the domain controller for the entry it is asked about, so
        ``conn`` must be bound as the user on a DC of the user's own domain."""
        conn.search(user_dn, "(objectClass=*)", search_scope=BASE, attributes=["tokenGroups"])
        entries = [e for e in conn.response or [] if e.get("type") == "searchResEntry"]
        if len(entries) != 1:
            raise LookupError("tokenGroups not readable")
        raw = entries[0].get("raw_attributes", {}).get("tokenGroups") or []
        have = {sid_text(bytes(v)).upper() for v in raw}
        for role in _ROLE_ORDER:
            for group in self._cfg.role_groups.get(role, []):  # type: ignore[call-overload]
                sid = group.upper() if _SID_RE.match(group) else self._sid_of(conn, group)
                if sid is not None and sid in have:
                    return str(role)
        return None

    def _sid_of(self, conn: Connection, group_dn: str) -> str | None:
        key = _norm_dn(group_dn)
        if key not in self._group_sids:
            try:
                conn.search(
                    group_dn, "(objectClass=*)", search_scope=BASE, attributes=["objectSid"]
                )
            except LDAPException:
                return None  # no such group here (or another domain's: give its SID instead)
            entries = [e for e in conn.response or [] if e.get("type") == "searchResEntry"]
            raw = entries[0].get("raw_attributes", {}).get("objectSid") if entries else None
            if not raw:
                return None
            self._group_sids[key] = sid_text(bytes(raw[0])).upper()
        return self._group_sids[key]

    def _user(self, conn: Connection, username: str, dn: str, groups: list[str]) -> DirectoryUser:
        """``conn`` is bound as the user."""
        if self._cfg.group_resolution == "token_groups":
            role = self._token_role(conn, dn)
        else:
            role = role_for(tuple(groups), self._cfg.role_groups)  # type: ignore[arg-type]
        return DirectoryUser(name=username, dn=dn, groups=tuple(groups), role=role)

    def authenticate(self, username: str, password: str) -> DirectoryUser | None:
        """The user with their groups when the directory accepts the password; None when it
        does not (wrong password, unknown or ambiguous user). Raises :class:`DirectoryError`
        when the directory could not answer."""
        if not password or not username:
            return None  # never let an empty password reach the server (anonymous bind)
        cfg = self._cfg
        try:
            if cfg.user_dn_template is not None:
                # the template is either a DN (escape as an RDN value) or a UPN like user@realm
                safe = escape_rdn(username) if "=" in cfg.user_dn_template else username
                user_dn = cfg.user_dn_template.replace("{username}", safe)
                try:
                    conn = self._connect(user_dn, password)
                except LDAPBindError:
                    return None
                try:
                    if "=" in cfg.user_dn_template:
                        dn, groups = self._entry(conn, user_dn, BASE, "(objectClass=*)")
                    else:  # bound by UPN: find the entry that is "me"
                        base = cfg.user_search_base or _base_from_upn(user_dn)
                        # Active Directory accepts user@domain also when the account has no
                        # userPrincipalName attribute (the implicit UPN is sAMAccountName@domain)
                        flt = (
                            f"(|(userPrincipalName={escape_filter_chars(user_dn)})"
                            f"(sAMAccountName={escape_filter_chars(username)}))"
                        )
                        dn, groups = self._entry(conn, base, SUBTREE, flt)
                    return self._user(conn, username, dn, groups)
                except LookupError:
                    return None
                finally:
                    conn.unbind()

            # search, then bind as what was found
            service_pw = cfg.bind_password.get_secret_value() if cfg.bind_password else ""
            if cfg.bind_dn and not service_pw:
                raise DirectoryError("api.ldap.bind_dn is set but bind_password is empty")
            try:
                service = self._connect(cfg.bind_dn or "", service_pw)
            except LDAPBindError as exc:
                raise DirectoryError("the directory refused the service account") from exc
            try:
                flt = cfg.user_filter.replace("{username}", escape_filter_chars(username))
                try:
                    dn, groups = self._entry(service, cfg.user_search_base or "", SUBTREE, flt)
                except LookupError:
                    return None
            finally:
                service.unbind()
            try:
                as_user = self._connect(dn, password)
            except LDAPBindError:
                return None
            try:
                return self._user(as_user, username, dn, groups)
            except LookupError:
                return None
            finally:
                as_user.unbind()
        except DirectoryError:
            raise
        except LDAPException as exc:
            raise DirectoryError(f"directory unavailable: {type(exc).__name__}") from exc
        except OSError as exc:
            raise DirectoryError(f"directory unreachable: {type(exc).__name__}") from exc
        except Exception as exc:
            # anything unexpected from the client library is "could not ask", never "accepted"
            raise DirectoryError(f"directory client error: {type(exc).__name__}") from exc


def _base_from_upn(upn: str) -> str:
    """``user@example.internal`` -> ``dc=example,dc=internal``."""
    realm = upn.partition("@")[2]
    return ",".join(f"dc={part}" for part in realm.split(".") if part)
