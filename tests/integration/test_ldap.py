"""Directory sign-in against a real OpenLDAP (the lab image and seed, ``lab/ldap/seed.ldif``).

A fake directory cannot tell how a real server words "wrong password": the first live run
showed ldap3 raising ``LDAPInvalidCredentialsResult`` where the code expected ``LDAPBindError``,
which turned every wrong password into "directory unavailable".
"""

from __future__ import annotations

import os
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from ogar.backends.directory import DirectoryError, LdapDirectory
from ogar.backends.directory.ldap import role_for
from ogar.config import LdapConfig

pytestmark = pytest.mark.integration

SEED = Path(__file__).parents[2] / "lab" / "ldap" / "seed.ldif"
PEOPLE = "ou=people,dc=lab,dc=test"
ROLES = {
    "analyst": ["cn=soc,ou=groups,dc=lab,dc=test"],
    "lead": ["cn=soc-leads,ou=groups,dc=lab,dc=test"],
}


@pytest.fixture(scope="module")
def ldap_url() -> Iterator[str]:
    if url := os.environ.get("OGAR_TEST_LDAP_URL"):
        yield url
        return
    from testcontainers.core.container import DockerContainer

    container = (
        DockerContainer("osixia/openldap:1.5.0")
        .with_command("--copy-service")
        .with_env("LDAP_ORGANISATION", "OGAR Test")
        .with_env("LDAP_DOMAIN", "lab.test")
        .with_env("LDAP_ADMIN_PASSWORD", "test-admin-password")
        .with_env("LDAP_READONLY_USER", "true")
        .with_env("LDAP_READONLY_USER_USERNAME", "ogar-reader")
        .with_env("LDAP_READONLY_USER_PASSWORD", "ogar-lab-reader")
        .with_volume_mapping(
            str(SEED), "/container/service/slapd/assets/config/bootstrap/ldif/custom/50-ogar.ldif"
        )
        .with_exposed_ports(389)
    )
    with container:
        url = f"ldap://{container.get_container_host_ip()}:{container.get_exposed_port(389)}"
        probe = _direct(url)
        for _ in range(60):  # slapd loads the seed after it starts listening
            try:
                if probe.authenticate("ewa", "ewa-lab-password-1") is not None:
                    break
            except DirectoryError:
                pass
            time.sleep(1)
        else:
            pytest.fail("the test directory did not come up")
        yield url


def _direct(url: str) -> LdapDirectory:
    return LdapDirectory(
        LdapConfig(
            url=url,
            allow_insecure=True,
            user_dn_template=f"uid={{username}},{PEOPLE}",
            role_groups=ROLES,  # type: ignore[arg-type]
        )
    )


def _search(url: str, reader_password: str = "ogar-lab-reader") -> LdapDirectory:
    return LdapDirectory(
        LdapConfig(
            url=url,
            allow_insecure=True,
            bind_dn="cn=ogar-reader,dc=lab,dc=test",
            bind_password=reader_password,  # type: ignore[arg-type]
            user_search_base=PEOPLE,
            user_filter="(uid={username})",
            role_groups=ROLES,  # type: ignore[arg-type]
        )
    )


@pytest.mark.parametrize("mode", ["direct", "search"])
def test_sign_in_and_roles(ldap_url: str, mode: str) -> None:
    directory = _direct(ldap_url) if mode == "direct" else _search(ldap_url)
    ewa = directory.authenticate("ewa", "ewa-lab-password-1")
    assert ewa is not None and ewa.dn == f"uid=ewa,{PEOPLE}"
    assert role_for(ewa.groups, ROLES) == "analyst"
    szef = directory.authenticate("szef", "szef-lab-password-1")
    assert szef is not None and role_for(szef.groups, ROLES) == "lead"  # highest group wins
    kadry = directory.authenticate("kadry", "kadry-lab-password-1")
    assert kadry is not None and role_for(kadry.groups, ROLES) is None  # known, but no access


@pytest.mark.parametrize("mode", ["direct", "search"])
@pytest.mark.parametrize(
    ("user", "password"),
    [
        ("ewa", "not-the-password"),
        ("ewa", ""),  # must never become an anonymous bind
        ("ghost", "ewa-lab-password-1"),
        ("*)(uid=*", "ewa-lab-password-1"),  # filter injection
        (f"ewa,{PEOPLE}", "ewa-lab-password-1"),  # DN injection
        ("*", "ewa-lab-password-1"),
    ],
)
def test_refusals_are_refusals_not_outages(
    ldap_url: str, mode: str, user: str, password: str
) -> None:
    directory = _direct(ldap_url) if mode == "direct" else _search(ldap_url)
    assert directory.authenticate(user, password) is None


def test_outages_are_outages_not_refusals(ldap_url: str) -> None:
    # A wrong service-account password is a deployment fault, never "this user may not sign
    # in". The test server answers it either with invalidCredentials or - after the failed
    # binds of the tests above - by dropping the connection; both must surface as an error.
    fault = "service account|directory un(available|reachable)"
    with pytest.raises(DirectoryError, match=fault):
        _search(ldap_url, reader_password="wrong").authenticate("ewa", "ewa-lab-password-1")
    host = ldap_url.rsplit(":", 1)[0]
    nowhere = LdapDirectory(
        LdapConfig(
            url=f"{host}:1",
            allow_insecure=True,
            timeout_s=2,
            user_dn_template=f"uid={{username}},{PEOPLE}",
            role_groups=ROLES,  # type: ignore[arg-type]
        )
    )
    with pytest.raises(DirectoryError):
        nowhere.authenticate("ewa", "ewa-lab-password-1")
    # StartTLS against a certificate nobody vouched for must fail closed
    untrusted = LdapDirectory(
        LdapConfig(
            url=ldap_url,
            start_tls=True,
            user_dn_template=f"uid={{username}},{PEOPLE}",
            role_groups=ROLES,  # type: ignore[arg-type]
        )
    )
    with pytest.raises(DirectoryError):
        untrusted.authenticate("ewa", "ewa-lab-password-1")
