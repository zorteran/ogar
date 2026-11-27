"""Directory (LDAP / Active Directory) sign-in. Network access lives under ``ogar.backends``."""

from ogar.backends.directory.ldap import DirectoryError, DirectoryUser, LdapDirectory

__all__ = ["DirectoryError", "DirectoryUser", "LdapDirectory"]
