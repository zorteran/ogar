// Operations overview: every operation with its scope as code. A sortable table by default
// (cards are one click away), active operations first; archived ones are put away, not lost.

import * as api from "../api.js";
import * as archive from "../archive.js";
import { h, icon } from "../dom.js";
import { fmt, t, tk, tn } from "../i18n.js";
import * as prefs from "../prefs.js";
import * as router from "../router.js";
import * as ui from "../ui.js";
import { newOperationDialog, quickOperation } from "../wizard.js";
import { windowText } from "../scope.js";

const VIEW_PREF = "ops-view";
const SHOWS = ["active", "archived", "all"];

const stamp = (value) => (value ? Date.parse(value) || 0 : 0);

function scopeLines(op) {
  const lines = [[t("scope.primary"), op.scope.index_patterns]];
  for (const [name, patterns] of Object.entries(op.scope.sources || {})) lines.push([name, patterns]);
  return lines;
}

const windowCell = (op) => (op.scope.window_days ? windowText(op.scope) : `${fmt.day(op.scope.time_from)} → ${fmt.day(op.scope.time_to)}`);

/** "not served by this instance": the environment is not in this instance's configuration. */
const notServed = (op, served) => (served && !served.has(op.environment) ? h("span", { class: "chip faint", title: t("ops.not_served_title") }, icon("blocked"), t("ops.not_served")) : null);

/** Counts of one row, from the overview (null when it could not be loaded). */
function counts(row, tags = true) {
  const s = row.stats;
  if (!s) return h("span", { class: "faint" }, "–");
  return h("div", { class: "row wrapping" },
    h("span", { class: "chip" }, icon("missions"), tn("n.missions", s.missions)),
    tags && s.missions_running ? ui.tag(t("ops.active", { n: s.missions_running }), "accent", "play") : null,
    s.findings ? h("span", { class: "chip" }, icon("finding"), tn("n.findings", s.findings)) : null,
    s.gaps ? h("span", { class: "badge tone-violet" }, icon("eyeoff"), tn("n.gaps", s.gaps)) : null,
    s.pending_actions ? ui.tag(t("actions.pending_n", { n: s.pending_actions }), "amber", "clock") : null);
}

function card(ctx, row, served) {
  const op = row.op;
  return h("a", { class: ["card", op.archived_at ? "is-archived" : ""], href: router.href(["o", op.name]), dataset: { navItem: "1", fkey: `op-${op.id}` } },
    h("div", { class: "row" }, h("h3", { class: "grow trunc" }, op.name), archive.badge(op), ui.classification(op.classification)),
    h("div", { class: "row wrapping" }, ui.tag(tk("phase", op.phase), "blue"), h("span", { class: "chip", title: t("ops.environment") }, icon("environment"), op.environment), notServed(op, served), op.team ? h("span", { class: "chip" }, icon("user"), op.team) : null),
    ui.kv([
      [t("scope.window"), h("span", { class: "mono" }, windowCell(op))],
      ...scopeLines(op).map(([name, patterns]) => [name, h("span", { class: "mono wrap" }, patterns.join(", "))]),
    ]),
    counts(row));
}

function opTable(ctx, rows, served) {
  const num = (value) => (value === null || value === undefined ? h("span", { class: "faint" }, "–") : value ? fmt.num(value) : h("span", { class: "faint" }, "0"));
  const stat = (key) => (row) => (row.stats ? row.stats[key] : null);
  return ui.table([
    { label: t("ops.col.name"), render: (r) => h("span", { class: "row" }, h("a", { class: "clip", href: router.href(["o", r.op.name]), title: r.op.name }, r.op.name), archive.badge(r.op), notServed(r.op, served)), sort: (r) => r.op.name.toLowerCase() },
    { label: t("ops.col.env"), cls: "opt fit", render: (r) => h("span", { class: "chip", title: t("ops.environment") }, icon("environment"), r.op.environment), sort: (r) => r.op.environment },
    { label: t("ops.col.phase"), cls: "fit", render: (r) => ui.tag(tk("phase", r.op.phase), "blue"), sort: (r) => r.op.phase },
    { label: t("ops.col.window"), cls: "opt fit", render: (r) => h("span", { class: "mono" }, windowCell(r.op)), sort: (r) => stamp(r.op.scope.time_from) },
    { label: t("ops.col.missions"), cls: "fit num", render: (r) => h("span", { class: "row", style: { "justify-content": "flex-end" } },
      r.stats && r.stats.missions_running ? ui.tag(t("ops.active", { n: r.stats.missions_running }), "accent", "play") : null, num(stat("missions")(r))), sort: stat("missions") },
    { label: t("ops.col.findings"), cls: "opt fit num", render: (r) => num(stat("findings")(r)), sort: stat("findings") },
    { label: t("ops.col.gaps"), cls: "opt fit num", render: (r) => (r.stats && r.stats.gaps ? h("span", { class: "badge tone-violet" }, icon("eyeoff"), fmt.num(r.stats.gaps)) : num(stat("gaps")(r))), sort: stat("gaps") },
    { label: t("ops.col.waiting"), cls: "fit num", render: (r) => (r.stats && r.stats.pending_actions ? ui.tag(fmt.num(r.stats.pending_actions), "amber", "clock") : num(stat("pending_actions")(r))), sort: stat("pending_actions") },
    { label: t("ops.col.activity"), cls: "fit", render: (r) => ui.time(r.last, "rel"), sort: (r) => stamp(r.last) },
    { label: t("ops.col.actions"), cls: "fit sticky-end", render: (r) => archive.menu(ctx, r.op, { missions: r.stats ? r.stats.missions : null }) },
  ], rows, {
    key: (r) => r.op.id, onOpen: (r) => ctx.go(["o", r.op.name]), label: t("nav.operations"),
    rowAttrs: (r) => ({ class: r.op.archived_at ? "row-archived" : null }),
    empty: ui.empty(t("state.no_match"), null, { compact: true }),
  });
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
  const show = SHOWS.includes(ctx.q.show) ? ctx.q.show : "active";
  const env = ctx.q.env || "";
  const mode = prefs.read(VIEW_PREF, "table") === "cards" ? "cards" : "table";
  const needle = (ctx.q.q || "").toLowerCase();
  const all = ctx.ops;
  const archivedN = all.filter((op) => op.archived_at).length;
  const environments = [...new Set(all.map((op) => op.environment))].sort();
  const makeActions = () => [
    ui.gated(ctx, "lead", ui.button(t("wiz.new"), { kind: "primary", glyph: "plus", onclick: () => newOperationDialog(ctx) })),
    ui.gated(ctx, "lead", ui.button(t("wiz.quick"), { glyph: "play", title: t("wiz.quick_title"), onclick: () => quickOperation(ctx) })),
    ui.linkButton(t("nav.sources"), router.href(["sources"]), { glyph: "database", title: t("ops.sources_title") }),
  ];
  const head = ui.viewHead({ title: t("ops.title"), sub: t("ops.sub", { n: all.length - archivedN }), actions: makeActions() });
  if (!all.length) return [head, firstRun(makeActions)];

  const toolbar = h("div", { class: "toolbar" },
    ui.search(ctx.q.q, (q) => ctx.setQuery({ q }), t("ops.filter")),
    ui.segmented(SHOWS.map((value) => ({ value, label: tk("ops.show", value), count: value === "active" ? all.length - archivedN : value === "archived" ? archivedN : all.length })), show,
      (value) => ctx.setQuery({ show: value === "active" ? null : value }), t("ops.show_label")),
    environments.length > 1 ? ui.select([{ value: "", label: t("ops.env_all") }, ...environments.map((name) => ({ value: name, label: name }))], env, (value) => ctx.setQuery({ env: value || null }), { "aria-label": t("ops.env_filter"), title: t("ops.env_filter") }) : null,
    h("span", { class: "grow" }),
    ui.segmented([{ value: "table", label: t("ops.view_table"), icon: "table" }, { value: "cards", label: t("ops.view_cards"), icon: "dashboard" }], mode,
      (value) => { prefs.write(VIEW_PREF, value === "table" ? null : value); ctx.rerender(); }, t("ops.view_label")));

  const body = ui.loader(
    // the counts come in one call; without them the list still works, only the numbers are dashes
    () => Promise.all([api.get("/api/operations/overview", 10).catch(() => null), api.get("/api/environments", 60).catch(() => null)]),
    ([overview, environmentList]) => {
      const stats = overview ? Object.fromEntries(overview.map((row) => [row.id, row])) : {};
      const served = environmentList ? new Set(environmentList.map((e) => e.name)) : null;
      const rows = all
        .filter((op) => (show === "all" || (show === "archived") === Boolean(op.archived_at)) && (!env || op.environment === env)
          && (!needle || `${op.name} ${op.environment} ${op.phase} ${op.team || ""}`.toLowerCase().includes(needle)))
        .map((op) => ({ op, stats: stats[op.id] || null, last: stats[op.id] ? stats[op.id].last_activity : op.created_at }))
        .sort((a, b) => stamp(b.last) - stamp(a.last)); // newest activity first
      if (!rows.length) {
        const none = show === "active" && !needle && !env && archivedN ? t("ops.none_active") : show === "archived" && !needle && !env ? t("ops.none_archived") : t("state.no_match");
        return ui.empty(none, null, { compact: true });
      }
      return mode === "cards" ? h("div", { class: "cards" }, rows.map((row) => card(ctx, row, served))) : opTable(ctx, rows, served);
    }, { lines: 6 });
  return [head, toolbar, body];
}
