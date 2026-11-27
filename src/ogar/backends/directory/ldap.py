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
import ssl
from dataclasses import dataclass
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


def _norm_dn(dn: str) -> str:
    """Case-insensitive DN comparison without whitespace around separators."""
    return ",".join(part.strip() for part in dn.split(",")).lower()


def role_for(groups: tuple[str, ...], role_groups: dict[str, list[str]]) -> str | None:
    """Highest role one of whose groups the user is in; None = no access."""
    have = {_norm_dn(g) for g in groups}
    for role in ("admin", "lead", "analyst", "viewer"):
        if have & {_norm_dn(g) for g in role_groups.get(role, [])}:
            return role
    return None


class LdapDirectory:
    def __init__(self, config: LdapConfig) -> None:
        self._cfg = config
        #: ldap3 packs socket timeouts as whole seconds
        self._timeout = max(1, math.ceil(config.timeout_s))

    def _server(self) -> Server:
        cfg = self._cfg
        secure = cfg.url.lower().startswith("ldaps://") or cfg.start_tls
        tls = None
        if secure:
            tls = Tls(
                validate=ssl.CERT_REQUIRED,
                ca_certs_file=str(cfg.ca_file) if cfg.ca_file else None,
                version=ssl.PROTOCOL_TLS_CLIENT,
            )
        return Server(cfg.url, tls=tls, connect_timeout=self._timeout, get_info="NO_INFO")

    def _connect(self, user: str, password: str) -> Connection:
        """A bound connection, or LDAPBindError when the server refuses the credentials.
        Every other failure (network, TLS, protocol) propagates as it is."""
        conn = Connection(
            self._server(),
            user=user,
            password=password,
            receive_timeout=self._timeout,
            raise_exceptions=True,
            read_only=True,
            auto_bind="NONE",
        )
        conn.open()
        if self._cfg.start_tls:
            conn.start_tls()
        try:
            bound = conn.bind()
        except LDAPInvalidCredentialsResult as exc:
            # how the server says "wrong password" (also: unknown, locked or disabled user)
            raise LDAPBindError("invalid credentials") from exc
        if not bound:
            raise LDAPBindError("bind refused")
        return conn

    def _entry(self, conn: Connection, base: str, scope: Any, flt: str) -> tuple[str, list[str]]:
        attr = self._cfg.group_attribute
        conn.search(base, flt, search_scope=scope, attributes=[attr], size_limit=2)
        entries = [e for e in conn.response or [] if e.get("type") == "searchResEntry"]
        if len(entries) != 1:
            raise LookupError(f"{len(entries)} entries")
        values = entries[0].get("attributes", {}).get(attr) or []
        groups = [values] if isinstance(values, str) else [str(v) for v in values]
        return str(entries[0]["dn"]), groups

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
                except LookupError:
                    return None
                finally:
                    conn.unbind()
                return DirectoryUser(name=username, dn=dn, groups=tuple(groups))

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
                self._connect(dn, password).unbind()
            except LDAPBindError:
                return None
            return DirectoryUser(name=username, dn=dn, groups=tuple(groups))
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
