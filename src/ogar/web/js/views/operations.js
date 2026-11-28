// Operations overview: every operation with its scope as code.

import * as api from "../api.js";
import { h, icon } from "../dom.js";
import { fmt, t, tk, tn } from "../i18n.js";
import * as router from "../router.js";
import * as ui from "../ui.js";
import { newOperationDialog, quickOperation } from "../wizard.js";
import { windowText } from "../scope.js";

function scopeLines(op) {
  const lines = [[t("scope.primary"), op.scope.index_patterns]];
  for (const [name, patterns] of Object.entries(op.scope.sources || {})) lines.push([name, patterns]);
  return lines;
}

function card(op) {
  const counts = ui.loader(() => api.get(`/api/operations/${op.id}/summary`, 30), (s) => {
    const missions = Object.values(s.missions).reduce((a, b) => a + b, 0);
    const findings = Object.values(s.findings).reduce((a, b) => a + b, 0);
    const gaps = Object.values(s.gaps).reduce((a, b) => a + b, 0);
    const pending = s.actions.pending || 0;
    const running = (s.missions.running || 0) + (s.missions.open || 0);
    return h("div", { class: "row wrapping" },
      h("span", { class: "chip" }, icon("missions"), tn("n.missions", missions)),
      running ? ui.tag(t("ops.active", { n: running }), "accent", "play") : null,
      findings ? h("span", { class: "chip" }, icon("finding"), tn("n.findings", findings)) : null,
      gaps ? h("span", { class: "badge tone-violet" }, icon("eyeoff"), tn("n.gaps", gaps)) : null,
      pending ? ui.tag(t("actions.pending_n", { n: pending }), "amber", "clock") : null);
  }, { lines: 1, onError: () => h("span", { class: "faint" }, "–") });
  return h("a", { class: "card", href: router.href(["o", op.name]), dataset: { navItem: "1", fkey: `op-${op.id}` } },
    h("div", { class: "row" }, h("h3", { class: "grow trunc" }, op.name), ui.classification(op.classification)),
    h("div", { class: "row wrapping" }, ui.tag(tk("phase", op.phase), "blue"), h("span", { class: "chip", title: t("ops.environment") }, icon("environment"), op.environment), op.team ? h("span", { class: "chip" }, icon("user"), op.team) : null),
    ui.kv([
      [t("scope.window"), h("span", { class: "mono" }, op.scope.window_days ? windowText(op.scope) : `${fmt.day(op.scope.time_from)} → ${fmt.day(op.scope.time_to)}`)],
      ...scopeLines(op).map(([name, patterns]) => [name, h("span", { class: "mono wrap" }, patterns.join(", "))]),
    ]),
    counts);
}

/** First run: no operation exists, so say what one is and which of the two buttons to press. */
function firstRun(makeActions) {
  const [wizard, quick] = makeActions();
  wizard.classList.remove("primary");
  quick.classList.add("primary"); // one click is the recommended way in
  return h("div", { class: "empty first-run" }, icon("operations"), h("strong", {}, t("ops.first_title")), h("p", {}, t("ops.first_text")),
    h("div", { class: "first-run-choices" },
      h("div", { class: "col" }, quick, h("span", { class: "faint wrap" }, t("ops.first_quick"))),
      h("div", { class: "col" }, wizard, h("span", { class: "faint wrap" }, t("ops.first_wizard")))),
    h("code", { class: "chip mono" }, "ogar operation create --name <nazwa> --index 'logs-*' --from … --to …"));
}

export function view(ctx) {
  const ops = [...ctx.ops].sort((a, b) => (a.created_at < b.created_at ? 1 : -1));
  const needle = (ctx.q.q || "").toLowerCase();
  const shown = ops.filter((op) => !needle || `${op.name} ${op.environment} ${op.phase} ${op.team || ""}`.toLowerCase().includes(needle));
  const makeActions = () => [
    ui.gated(ctx, "lead", ui.button(t("wiz.new"), { kind: "primary", glyph: "plus", onclick: () => newOperationDialog(ctx) })),
    ui.gated(ctx, "lead", ui.button(t("wiz.quick"), { glyph: "play", title: t("wiz.quick_title"), onclick: () => quickOperation(ctx) })),
    ui.linkButton(t("nav.sources"), router.href(["sources"]), { glyph: "database", title: t("ops.sources_title") }),
  ];
  return [
    ui.viewHead({ title: t("ops.title"), sub: t("ops.sub", { n: ops.length }), actions: makeActions() }),
    h("div", { class: "toolbar" }, ui.search(ctx.q.q, (q) => ctx.setQuery({ q }), t("ops.filter"))),
    !ops.length
      ? firstRun(makeActions)
      : !shown.length ? ui.empty(t("state.no_match"), null, { compact: true })
      : h("div", { class: "cards" }, shown.map(card)),
  ];
}
