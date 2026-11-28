// Help for the screen that is on: a side panel with what the screen is for, the typical clicks
// and the terms that confuse. The text lives in the dictionaries under hlp.<screen>.* (title,
// purpose, step1.., term1.k / term1.d.., tab.<id>); this file only says how many of each a
// screen has (tests/unit/test_web_static.py checks every one exists in both languages).

import { h } from "./dom.js";
import { t, tk } from "./i18n.js";
import * as ui from "./ui.js";

const MISSION_TABS = ["hunt", "graph", "ledger", "trace", "report", "chat"];

/** screen id -> number of typical clicks and of terms (and the tabs it explains). */
export const HELP = {
  operations: { steps: 5, terms: 4 },
  sources: { steps: 3, terms: 1 },
  dashboard: { steps: 3, terms: 3 },
  missions: { steps: 3, terms: 3 },
  mission: { steps: 3, terms: 4, tabs: MISSION_TABS },
  alerts: { steps: 3, terms: 4 },
  ledger: { steps: 3, terms: 3 },
  actions: { steps: 3, terms: 3 },
  detections: { steps: 3, terms: 3 },
  coverage: { steps: 3, terms: 5 },
  environment: { steps: 3, terms: 4 },
  knowledge: { steps: 3, terms: 3 },
  intel: { steps: 3, terms: 3 },
  reports: { steps: 3, terms: 3 },
  quality: { steps: 3, terms: 3 },
};

const range = (n) => Array.from({ length: n }, (_, i) => i + 1);

/** Tooltip text of one mission tab (the same line the panel shows). */
export const missionTabHint = (tab) => tk("hlp", `mission.tab.${tab}`);

function screenSection(id) {
  const spec = HELP[id];
  const k = (field) => tk("hlp", `${id}.${field}`);
  return [
    h("p", { class: "help-purpose" }, k("purpose")),
    h("h3", { class: "help-h" }, t("hlp.h.steps")),
    h("ol", { class: "help-steps" }, range(spec.steps).map((i) => h("li", {}, k(`step${i}`)))),
    spec.terms ? [h("h3", { class: "help-h" }, t("hlp.h.terms")),
      h("dl", { class: "help-terms" }, range(spec.terms).map((i) => [h("dt", {}, k(`term${i}.k`)), h("dd", {}, k(`term${i}.d`))]))] : null,
    spec.tabs ? [h("h3", { class: "help-h" }, t("hlp.h.tabs")),
      h("dl", { class: "help-terms" }, spec.tabs.map((tab) => [h("dt", {}, tk("tab", tab)), h("dd", {}, k(`tab.${tab}`))]))] : null,
  ];
}

/**
 * Open the panel. ``screen`` is the id of the screen on (no help of its own: shortcuts only),
 * ``rows`` the [keys, i18n key] shortcut rows the shell owns, ``onTour`` starts the tour,
 * ``shortcuts`` opens the shortcut list expanded.
 */
export function open({ screen, rows, onTour, shortcuts = false }) {
  if (ui.dialogOpen()) return;
  const known = screen in HELP;
  const keys = h("details", { class: "help-keys", open: shortcuts || !known }, h("summary", {}, t("help.title")),
    h("div", { class: "keys-grid" }, rows.map(([combo, key]) => [h("span", {}, combo.split(/\s+/).map((c) => [h("kbd", {}, c), " "])), h("span", {}, t(key))])),
    ui.note(t("help.writes"), "", "lock"));
  ui.dialog({
    title: known ? t("help.screen_title", { screen: tk("hlp", `${screen}.title`) }) : t("help.title"),
    side: true,
    body: [h("div", { class: "help-body", tabindex: "-1", autofocus: true }, known ? screenSection(screen) : h("p", { class: "muted" }, t("help.no_screen"))), keys],
    actions: [
      ui.button(t("tour.start"), { glyph: "play", onclick: () => { ui.closeDialog(); onTour(); } }),
      ui.button(t("action.close"), { onclick: ui.closeDialog }),
    ],
  });
}
