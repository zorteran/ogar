"""The web UI is static files without a build step (ADR-014). These checks stand in for a
frontend toolchain: air-gap, no markup injection, colour tokens in one place, i18n parity."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

WEB = Path(__file__).resolve().parents[2] / "src" / "ogar" / "web"
JS = sorted((WEB / "js").rglob("*.js"))
CSS = sorted((WEB / "css").rglob("*.css"))
TEXT_FILES = [*JS, *CSS, WEB / "index.html"]

#: screens the shell routes to; each must exist as a module exporting ``view``
SCREENS = (
    "operations",
    "sources",
    "dashboard",
    "missions",
    "alerts",
    "mission",
    "ledger",
    "actions",
    "detections",
    "coverage",
    "environment",
    "knowledge",
    "intel",
    "reports",
    "quality",
)
URL = re.compile(r"""(?:https?:)?//[A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z]{2,}""")
#: the only absolute URL allowed in the UI sources: XML namespaces
ALLOWED_URLS = ("http://www.w3.org/",)
INJECTION = re.compile(
    r"\b(innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\s*\(|new\s+Function\b)"
)
COLOUR = re.compile(r"#[0-9a-fA-F]{3,8}\b|\brgba?\(|\bhsla?\(")
LITERAL_KEY = re.compile(r"""\bt\(\s*["']([a-z0-9_.-]+)["']""")
PREFIX_KEY = re.compile(r"""\btk\(\s*["']([a-z0-9_.-]+)["']""")
PLURAL_KEY = re.compile(r"""\btn\(\s*["']([a-z0-9_.-]+)["']""")
PLACEHOLDER = re.compile(r"\{(\w+)\}")


def _dict(lang: str) -> dict[str, str]:
    data = json.loads((WEB / "i18n" / f"{lang}.json").read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def _name(path: Path) -> str:
    return str(path.relative_to(WEB))


@pytest.mark.parametrize("path", TEXT_FILES, ids=_name)
def test_ui_never_references_another_host(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    for allowed in ALLOWED_URLS:
        text = text.replace(allowed, "")
    assert URL.findall(text) == [], "the UI must not name any external host (air-gap)"
    assert "@import" not in text and "url(" not in text.replace("url(#", "")


@pytest.mark.parametrize("path", JS, ids=_name)
def test_ui_never_injects_markup(path: Path) -> None:
    code = "\n".join(
        line for line in path.read_text(encoding="utf-8").splitlines()
        if not line.lstrip().startswith(("//", "*", "/*"))
    )  # fmt: skip
    assert INJECTION.findall(code) == [], "data and agent text go to the DOM as text only"


@pytest.mark.parametrize("path", [p for p in TEXT_FILES if p.name != "tokens.css"], ids=_name)
def test_colours_live_in_tokens_only(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    text = re.sub(r"&#\d+;|#/[^\s\"'`]*|href=\"#[^\"]*\"", "", text)  # entities and hash routes
    assert COLOUR.findall(text) == [], "colour values belong in css/tokens.css"


def test_every_screen_exists_and_exports_a_view() -> None:
    main = (WEB / "js" / "main.js").read_text(encoding="utf-8")
    for screen in SCREENS:
        module = WEB / "js" / "views" / f"{screen}.js"
        assert module.is_file(), f"missing screen module {screen}"
        assert re.search(r"export\s+function\s+view\s*\(", module.read_text(encoding="utf-8"))
        assert f'./views/{screen}.js"' in main
    index = (WEB / "index.html").read_text(encoding="utf-8")
    for sheet in re.findall(r'href="/static/(css/[^"]+)"', index):
        assert (WEB / sheet).is_file()
    assert not (WEB / "vendor").exists(), "the UI has no third-party code (ADR-014)"


def test_dictionaries_have_the_same_keys_and_placeholders() -> None:
    pl, en = _dict("pl"), _dict("en")
    assert sorted(pl) == sorted(en)
    for key, text in pl.items():
        assert text.strip() and en[key].strip(), key
        assert sorted(PLACEHOLDER.findall(text)) == sorted(PLACEHOLDER.findall(en[key])), key


def test_every_key_used_by_the_code_is_translated() -> None:
    keys = set(_dict("pl"))
    literal: set[str] = set()
    prefixes: set[str] = set()
    plurals: set[str] = set()
    for path in JS:
        code = path.read_text(encoding="utf-8")
        literal |= set(LITERAL_KEY.findall(code))
        prefixes |= set(PREFIX_KEY.findall(code))
        plurals |= set(PLURAL_KEY.findall(code))
    assert sorted(literal - keys) == []
    assert sorted(p for p in prefixes if not any(k.startswith(p + ".") for k in keys)) == []
    for plural in plurals:
        # Polish needs all four forms; English picks one/other from the same set of keys
        missing = [f for f in ("one", "few", "many", "other") if f"{plural}.{f}" not in keys]
        assert missing == [], plural


def test_both_themes_define_the_same_tokens() -> None:
    css = (WEB / "css" / "tokens.css").read_text(encoding="utf-8")
    dark, light = css.split(':root[data-theme="light"]')
    names = re.compile(r"(--[a-z0-9-]+)\s*:")
    colour_tokens = {
        name
        for name, value in re.findall(r"(--[a-z0-9-]+)\s*:\s*([^;]+);", dark)
        if COLOUR.search(value)
    }
    assert colour_tokens - set(names.findall(light)) == set(), "light theme misses tokens"


def test_review_and_proposal_vocabulary_is_translated() -> None:
    """Values the UI renders through ``tk``/template keys, which the literal-key scan cannot see."""
    keys = set(_dict("pl"))
    wanted = {
        *(f"review.{v}" for v in ("confirmed", "false_positive", "benign")),
        *(f"review.desc.{v}" for v in ("confirmed", "false_positive", "benign")),
        *(f"knowledge.kind.{k}" for k in ("host", "ip", "cidr", "account", "process", "domain")),
        *(f"knowledge.kind_hint.{k}" for k in ("process", "domain")),
        *(f"knowledge.state_{s}" for s in ("active", "proposed", "expired", "revoked", "rejected")),
        *(f"assessment.{v}" for v in ("malicious", "explained", "unassessed")),
        *(f"assessment.hint.{v}" for v in ("malicious", "explained", "unassessed")),
        "alerts.verdict.explained",
    }
    assert sorted(wanted - keys) == []
    review = (WEB / "js" / "review.js").read_text(encoding="utf-8")
    assert "/fact-drafts?reason=" in review and "/review`" in review


def test_classification_marks_are_decided_in_one_place() -> None:
    """The instance setting switches every mark off at once: only ``ui.js`` builds the strip and
    the badge, and the two tables with a classification column hide it with the same flag."""
    for path in JS:
        code = path.read_text(encoding="utf-8")
        if path.name != "ui.js":
            assert 'class: "cls"' not in code and '"clsbar"' not in code, _name(path)
    ui = (WEB / "js" / "ui.js").read_text(encoding="utf-8")
    assert "if (!cls.marks || !level) return null" in ui
    assert "bar.hidden = !cls.marks" in ui
    for view in ("intel", "quality"):
        code = (WEB / "js" / "views" / f"{view}.js").read_text(encoding="utf-8")
        assert "ui.classificationMarks()" in code, view


def test_quick_operation_name_uses_the_display_zone() -> None:
    """The name is hunt-YYYYMMDD-HHMM through fmt.stamp, the same zone as every other clock."""
    wizard = (WEB / "js" / "wizard.js").read_text(encoding="utf-8")
    assert "fmt.stamp(new Date())" in wizard
    assert "getHours(" not in wizard and "getFullYear(" not in wizard
    i18n = (WEB / "js" / "i18n.js").read_text(encoding="utf-8")
    assert "stamp(value)" in i18n and "fields(d)" in i18n


def test_sources_and_wizard_never_hold_a_secret_or_address() -> None:
    """The source form sends the key and never reads one back; nothing lab-specific is baked in."""
    sources = (WEB / "js" / "views" / "sources.js").read_text(encoding="utf-8")
    assert "api_key: null" in sources and "ca_pem: null" in sources  # toggling keeps stored secrets
    assert 'type: "password"' in sources
    for path in TEXT_FILES:
        assert not re.search(r"\b10\.\d+\.\d+\.\d+\b", path.read_text(encoding="utf-8")), _name(
            path
        )


def test_every_screen_has_help_checklist_and_tour_text_in_both_languages() -> None:
    """Guidance text is looked up with computed keys (``tk``), which the literal-key scan cannot
    see: check each screen of the rail and the shell has its help, each checklist step its text,
    each tour step its title and text, in Polish and English."""
    main = (WEB / "js" / "main.js").read_text(encoding="utf-8")
    rail = re.findall(r'\{ id: "(\w+)", icon: "\w+", key: "\w"', main)
    assert len(rail) == 12, rail
    help_js = (WEB / "js" / "help.js").read_text(encoding="utf-8")
    spec = {
        name: (int(steps), int(terms or 0))
        for name, steps, terms in re.findall(
            r"^  (\w+): \{ steps: (\d+)(?:, terms: (\d+))?", help_js, re.M
        )
    }
    assert set(rail) | {"operations", "sources", "mission"} <= set(spec), "a screen has no help"
    next_js = (WEB / "js" / "next.js").read_text(encoding="utf-8")
    ids_block = re.search(r"STEP_IDS = \[(.*?)\]", next_js, re.S)
    assert ids_block is not None
    step_ids = re.findall(r'"(\w+)"', ids_block.group(1))
    tour_js = (WEB / "js" / "tour.js").read_text(encoding="utf-8")
    tour_ids = re.findall(r'\{ id: "(\w+)", anchor:', tour_js)
    assert 6 <= len(tour_ids) <= 8 and len(step_ids) == 10
    for lang in ("pl", "en"):
        keys = _dict(lang)
        wanted = {f"hlp.{s}.title" for s in spec} | {f"hlp.{s}.purpose" for s in spec}
        for screen, (steps, terms) in spec.items():
            wanted |= {f"hlp.{screen}.step{i}" for i in range(1, steps + 1)}
            for i in range(1, terms + 1):
                wanted |= {f"hlp.{screen}.term{i}.k", f"hlp.{screen}.term{i}.d"}
        tabs = ("hunt", "graph", "ledger", "trace", "report", "chat")
        wanted |= {f"hlp.mission.tab.{tab}" for tab in tabs}
        for sid in step_ids:
            wanted |= {f"next.s.{sid}.{field}" for field in ("name", "desc", "cta")}
        wanted |= {f"next.state.{s}" for s in ("done", "next", "later", "optional")}
        for tid in tour_ids:
            wanted |= {f"tour.{tid}.title", f"tour.{tid}.text"}
        assert sorted(wanted - set(keys)) == [], lang
        for sid in step_ids:  # a checklist sentence stays short (docs/UX.md)
            assert len(keys[f"next.s.{sid}.desc"]) <= 140, (lang, sid)


def test_a_button_name_is_the_text_it_shows() -> None:
    """An aria-label replaces the words on a control. Checkboxes, hunt cards, graph nodes and
    the clock button are named by the text they show."""
    ui = (WEB / "js" / "ui.js").read_text(encoding="utf-8")
    assert "function shownText" in ui and "shownText(labelNode)" in ui
    nav = (WEB / "js" / "views" / "mission.js").read_text(encoding="utf-8")
    body = nav.split("function navAttrs", 1)[1].split("function ", 1)[0]
    assert 'role: "button"' in body and "aria-label" not in body
    graph = (WEB / "js" / "graph.js").read_text(encoding="utf-8")
    button = graph.split('class: ["gnode"', 1)[1].split("gnode-head", 1)[0]
    assert "aria-label" not in button
    top = (WEB / "js" / "main.js").read_text(encoding="utf-8")
    assert "prefs.tz_to_local" in top and 't("prefs.tz"' not in top


def test_guidance_never_writes_and_stays_dismissible() -> None:
    """The checklist only navigates or opens existing dialogs; the tour sets its flag on skip and
    on finish and puts no blocking layer on the page."""
    nxt = (WEB / "js" / "next.js").read_text(encoding="utf-8")
    assert "api.post" not in nxt and "api.put" not in nxt and "api.del" not in nxt
    tour = (WEB / "js" / "tour.js").read_text(encoding="utf-8")
    assert 'prefs.write(SEEN, "1")' in tour and "function skip" in tour
    css = (WEB / "css" / "app.css").read_text(encoding="utf-8")
    block = css.split(".tour {", 1)[1].split("}", 1)[0]
    assert "inset: 0" not in block and "pointer-events" not in block
