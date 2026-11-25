"""Turn a CTI document (PDF, HTML, text, STIX bundle, MISP event) into plain text + structure."""

from __future__ import annotations

import html
import io
import json
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

from ogar.graphs.kinds import Ioc

_MISP_TYPES = {
    "ip-src": "ipv4", "ip-dst": "ipv4", "domain": "domain", "hostname": "domain", "url": "url",
    "sha256": "sha256", "sha1": "sha1", "md5": "md5", "email-src": "email", "email-dst": "email",
}  # fmt: skip
_STIX_PATTERN = re.compile(
    r"\[(ipv4-addr:value|domain-name:value|url:value|file:hashes\.'?(SHA-256|SHA-1|MD5)'?|email-addr:value)\s*=\s*'([^']+)'\]"
)


@dataclass
class Document:
    title: str
    text: str
    media_type: str
    structured_iocs: list[Ioc] = field(default_factory=list)
    structured_techniques: list[str] = field(default_factory=list)
    structured_actors: list[str] = field(default_factory=list)


class _Text(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.parts: list[str] = []
        self.title = ""
        self._skip = 0
        self._in_title = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in ("script", "style", "noscript"):
            self._skip += 1
        self._in_title = tag == "title"
        if tag in ("p", "br", "li", "div", "tr", "h1", "h2", "h3", "h4"):
            self.parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        if tag in ("script", "style", "noscript") and self._skip:
            self._skip -= 1
        self._in_title = False

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title += data
        if not self._skip:
            self.parts.append(data)


def _from_stix(bundle: dict[str, Any], title: str) -> Document:
    doc = Document(title=title, text="", media_type="application/stix+json")
    texts = []
    for obj in bundle.get("objects", []):
        otype = obj.get("type")
        if otype == "report":
            doc.title = obj.get("name", doc.title)
        if obj.get("description"):
            texts.append(str(obj["description"]))
        if otype == "attack-pattern":
            for ref in obj.get("external_references", []):
                if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
                    doc.structured_techniques.append(ref["external_id"])
        elif otype == "intrusion-set":
            doc.structured_actors.append(obj.get("name", ""))
        elif otype == "indicator":
            for kind, hash_kind, value in _STIX_PATTERN.findall(obj.get("pattern", "")):
                ioc_type = {
                    "ipv4-addr:value": "ipv4", "domain-name:value": "domain", "url:value": "url",
                    "email-addr:value": "email",
                }.get(kind) or {"SHA-256": "sha256", "SHA-1": "sha1", "MD5": "md5"}[hash_kind]  # fmt: skip
                doc.structured_iocs.append(
                    Ioc(ioc_type=ioc_type, value=value, expires=obj.get("valid_until"))
                )
    doc.text = "\n".join(texts)
    return doc


def _from_misp(event: dict[str, Any], title: str) -> Document:
    event = event.get("Event", event)
    doc = Document(
        title=event.get("info", title),
        text=str(event.get("info", "")),
        media_type="application/misp+json",
    )
    attributes = list(event.get("Attribute", []))
    for obj in event.get("Object", []):
        attributes += obj.get("Attribute", [])
    for attr in attributes:
        ioc_type = _MISP_TYPES.get(attr.get("type", ""))
        if ioc_type and attr.get("value") and attr.get("to_ids", True):
            doc.structured_iocs.append(Ioc(ioc_type=ioc_type, value=str(attr["value"])))
        if attr.get("comment"):
            doc.text += "\n" + str(attr["comment"])
    for galaxy in event.get("Galaxy", []):
        for cluster in galaxy.get("GalaxyCluster", []):
            match = re.search(r"\bT\d{4}(?:\.\d{3})?\b", str(cluster.get("value", "")))
            if match:
                doc.structured_techniques.append(match.group())
            if galaxy.get("type") == "threat-actor":
                doc.structured_actors.append(str(cluster.get("value", "")))
    return doc


def load_document(path: Path) -> Document:
    data = path.read_bytes()
    suffix = path.suffix.lower()
    if suffix == ".pdf" or data[:5] == b"%PDF-":
        from pypdf import PdfReader

        reader = PdfReader(io.BytesIO(data))
        text = "\n".join((page.extract_text() or "") for page in reader.pages)
        meta_title = reader.metadata.title if reader.metadata else None
        return Document(title=str(meta_title or path.stem), text=text, media_type="application/pdf")
    if suffix == ".json":
        loaded = json.loads(data)
        if isinstance(loaded, dict) and loaded.get("type") == "bundle":
            return _from_stix(loaded, path.stem)
        if isinstance(loaded, dict) and ("Event" in loaded or "Attribute" in loaded):
            return _from_misp(loaded, path.stem)
        raise ValueError("JSON is neither a STIX bundle nor a MISP event")
    text = data.decode("utf-8", errors="replace")
    if suffix in (".html", ".htm") or "<html" in text[:2000].lower():
        parser = _Text()
        parser.feed(text)
        body = html.unescape("".join(parser.parts))
        return Document(
            title=parser.title.strip() or path.stem,
            text=re.sub(r"\n\s*\n+", "\n\n", body),
            media_type="text/html",
        )
    return Document(title=path.stem, text=text, media_type="text/plain")
