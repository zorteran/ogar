"""Deterministic indicator extraction from text (with defang handling). No LLM involved."""

from __future__ import annotations

import ipaddress
import re

from ogar.graphs.kinds import Ioc

_REFANG = [
    (re.compile(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)", re.I), "."),
    (re.compile(r"\[:\]"), ":"),
    (re.compile(r"\[@\]|\[at\]", re.I), "@"),
    (re.compile(r"\bhxxp(s?)://", re.I), r"http\1://"),
    (re.compile(r"\[://\]"), "://"),
]
_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_HASH = re.compile(
    r"(?<![A-Fa-f0-9])([A-Fa-f0-9]{64}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{32})(?![A-Fa-f0-9])"
)
_URL = re.compile(r"\bhttps?://[^\s\"'<>\])]+", re.I)
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_DOMAIN = re.compile(
    r"(?<![\w@/.\-])(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}(?![\w\-])", re.I
)
#: things that look like domains but are file names, namespaces or the reporters themselves
_NOT_TLD = {
    "exe", "dll", "sys", "ps1", "bat", "cmd", "vbs", "js", "jse", "hta", "lnk", "doc", "docx",
    "docm", "xls", "xlsx", "xlsm", "ppt", "pdf", "zip", "rar", "7z", "iso", "img", "tmp", "dat",
    "log", "txt", "json", "xml", "yml", "yaml", "py", "sh", "php", "asp", "aspx", "jsp", "html",
    "htm", "png", "jpg", "gif", "bin", "msi", "jar", "cab", "scr", "pif", "cpl", "db", "ini",
    "conf", "cfg", "bak", "old", "rtf", "csv", "md", "c", "h", "go", "rs",
}  # fmt: skip
BENIGN_DOMAINS = {
    "mitre.org", "attack.mitre.org", "microsoft.com", "github.com", "virustotal.com",
    "google.com", "w3.org", "example.com", "twitter.com", "x.com", "linkedin.com",
}  # fmt: skip


def refang(text: str) -> str:
    for pattern, repl in _REFANG:
        text = pattern.sub(repl, text)
    return text


def extract_iocs(text: str, *, first_reported: str | None = None) -> list[Ioc]:
    """IPs (public only), domains, URLs, hashes, e-mail addresses found in ``text``."""
    text = refang(text)
    found: dict[str, Ioc] = {}

    def add(ioc_type: str, value: str) -> None:
        ioc = Ioc(ioc_type=ioc_type, value=value, first_reported=first_reported)
        found.setdefault(ioc.dedup_key(), ioc)

    for match in _URL.findall(text):
        url = match.rstrip(".,;")
        add("url", url)
        host = url.split("://", 1)[1].split("/", 1)[0].split(":", 1)[0].lower()
        if host and not _IPV4.fullmatch(host) and host not in BENIGN_DOMAINS:
            add("domain", host)
    for match in _EMAIL.findall(text):
        add("email", match.lower())
    for match in _HASH.findall(text):
        add({64: "sha256", 40: "sha1", 32: "md5"}[len(match)], match.lower())
    for match in _IPV4.findall(text):
        try:
            address = ipaddress.ip_address(match)
        except ValueError:
            continue
        if (
            address.is_global
            or address in ipaddress.ip_network("203.0.113.0/24")
            or address in (ipaddress.ip_network("198.51.100.0/24"))
        ):  # documentation ranges are kept so lab reports work
            add("ipv4", match)
    emails = {i.value.split("@")[1] for i in found.values() if i.ioc_type == "email"}
    for match in _DOMAIN.findall(text):
        domain = match.lower().rstrip(".")
        tld = domain.rsplit(".", 1)[-1]
        if tld in _NOT_TLD or domain in BENIGN_DOMAINS or domain in emails:
            continue
        if any(domain.endswith("." + b) for b in BENIGN_DOMAINS):
            continue
        add("domain", domain)
    return sorted(found.values(), key=lambda i: i.dedup_key())
