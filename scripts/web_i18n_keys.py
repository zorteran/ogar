#!/usr/bin/env python3
"""List i18n keys used by the web UI and compare them with the dictionaries.

    python scripts/web_i18n_keys.py          # report missing / unused keys per language

Used during development; tests/unit/test_web_static.py enforces the same rules.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

WEB = Path(__file__).resolve().parent.parent / "src" / "ogar" / "web"
LITERAL = re.compile(r"""\bt[n]?\(\s*["']([a-z0-9_.]+)["']""")
PREFIX = re.compile(r"""\btk\(\s*["']([a-z0-9_.]+)["']""")
PLURAL = re.compile(r"""\btn\(\s*["']([a-z0-9_.]+)["']""")
PLURAL_FORMS = ("one", "few", "many", "other")


def used() -> tuple[set[str], set[str], set[str]]:
    literal: set[str] = set()
    prefixes: set[str] = set()
    plurals: set[str] = set()
    for path in sorted((WEB / "js").rglob("*.js")):
        text = path.read_text(encoding="utf-8")
        plurals |= set(PLURAL.findall(text))
        literal |= set(LITERAL.findall(text))
        prefixes |= set(PREFIX.findall(text))
    return literal - plurals, prefixes, plurals


def main() -> int:
    literal, prefixes, plurals = used()
    status = 0
    for lang in ("pl", "en"):
        keys = set(json.loads((WEB / "i18n" / f"{lang}.json").read_text(encoding="utf-8")))
        missing = sorted(k for k in literal if k not in keys)
        missing += sorted(f"{p}.other" for p in plurals if f"{p}.other" not in keys)
        missing += sorted(
            f"{p}.*" for p in prefixes if not any(k.startswith(p + ".") for k in keys)
        )
        known = literal | {f"{p}.{f}" for p in plurals for f in PLURAL_FORMS}
        unused = sorted(
            k for k in keys if k not in known and not any(k.startswith(p + ".") for p in prefixes)
        )
        print(f"[{lang}] {len(keys)} keys, missing {len(missing)}, unused {len(unused)}")
        for key in missing:
            print(f"  MISSING {key}")
        for key in unused:
            print(f"  unused  {key}")
        status |= bool(missing)
    return status


if __name__ == "__main__":
    sys.exit(main())
