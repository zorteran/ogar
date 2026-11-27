// Pickers that define what an operation may touch: patterns per source (offered from what the
// source reports, typed by hand if needed), the time window, the allowed write actions. Used by
// the new-operation wizard and by "Change scope"; the server builds the real Scope from them.

import * as api from "./api.js";
import { h, icon } from "./dom.js";
import { fmt, t } from "./i18n.js";
import * as ui from "./ui.js";

const DATASETS_SHOWN = 6;

/** "a, b\nc" -> ["a", "b", "c"] (no empties, no duplicates). */
export function splitPatterns(text) {
  return [...new Set(String(text || "").split(/[,\n]/).map((p) => p.trim()).filter(Boolean))];
}

const unique = (items) => [...new Set(items)];

// ---------------------------------------------------------------- patterns per source

/**
 * Patterns per source of an environment.
 * envSources: [{name, primary, kind}], initial: {source: [patterns]} (pre-ticked).
 * Returns {node, load(), value(), problems(), probes}.
 */
export function dataPicker(envSources, initial = {}) {
  const rows = new Map();
  const node = h("div", { class: "col", style: { gap: "12px" } });

  for (const source of envSources) {
    const manual = h("textarea", { class: "textarea mono", rows: "2", spellcheck: "false", "aria-label": t("wiz.manual"), placeholder: "logs-*, winlogbeat-*", style: { width: "100%" } });
    const row = { source, ticked: new Set(initial[source.name] || []), manual, skipped: false, probe: null, box: h("section", { class: "panel source-pick" }) };
    rows.set(source.name, row);
    node.append(row.box);
    paint(row);
  }

  function run(row) {
    row.probe = { status: "loading" };
    paint(row);
    api.get(`/api/sources/${encodeURIComponent(row.source.name)}/probe`, 0).then(
      (result) => { row.probe = { status: "done", result }; paint(row); },
      (error) => { row.probe = { status: "error", error }; paint(row); });
  }

  function paint(row) {
    const { source } = row;
    const patterns = unique([...(initial[source.name] || []), ...(row.probe && row.probe.result && row.probe.result.ok ? row.probe.result.patterns : [])]);
    const head = h("div", { class: "row wrapping" }, icon("database"), h("strong", { class: "mono" }, source.name),
      source.primary ? ui.tag(t("wiz.primary_required"), "accent") : null,
      source.kind ? h("span", { class: "chip" }, source.kind) : null);
    const body = [];
    const probe = row.probe;
    if (!probe || probe.status === "loading") {
      body.push(ui.spinner(t("wiz.probing")));
    } else if (probe.status === "error" || !probe.result.ok) {
      const text = probe.status === "error" ? probe.error.detail || probe.error.message : probe.result.error;
      body.push(ui.note([h("strong", {}, t("wiz.probe_failed")), h("div", { class: "mono wrap", style: { "margin-top": "4px" } }, text || "?")], "red", "cross"));
      body.push(h("div", { class: "row wrapping" },
        ui.button(t("wiz.retry"), { glyph: "refresh", onclick: () => run(row) }),
        source.primary ? h("span", { class: "muted" }, t("wiz.primary_cannot_skip"))
          : h("label", { class: "check" }, h("input", { type: "checkbox", checked: row.skipped, onchange: (event) => { row.skipped = event.target.checked; paint(row); } }), t("wiz.skip_source"))));
    } else {
      const result = probe.result;
      const datasets = Object.entries(result.datasets || {}).sort((a, b) => b[1] - a[1]);
      if (datasets.length) {
        body.push(h("div", { class: "row wrapping faint", style: { gap: "4px" } }, h("span", {}, t("wiz.datasets", { n: fmt.num(datasets.length) })),
          datasets.slice(0, DATASETS_SHOWN).map(([name, docs]) => h("span", { class: "chip mono" }, `${name} · ${fmt.compact(docs)}`))));
      }
      (result.notes || []).forEach((text) => body.push(ui.note(text, "amber", "warning")));
    }
    if (!(probe && probe.status !== "loading" && !source.primary && row.skipped && (probe.status === "error" || !probe.result.ok))) {
      if (patterns.length) {
        body.push(h("div", { class: "col", style: { gap: "4px" } },
          h("div", { class: "row" }, h("span", { class: "label" }, t("wiz.patterns")), h("span", { class: "spacer" }),
            ui.button(t("wiz.all"), { class: "small", onclick: () => { patterns.forEach((p) => row.ticked.add(p)); paint(row); } }),
            ui.button(t("wiz.none"), { class: "small", onclick: () => { row.ticked.clear(); paint(row); } })),
          h("div", { class: "pattern-list" }, patterns.map((pattern) => h("label", { class: "check" },
            h("input", { type: "checkbox", checked: row.ticked.has(pattern), onchange: (event) => { if (event.target.checked) row.ticked.add(pattern); else row.ticked.delete(pattern); } }),
            h("span", { class: "mono" }, pattern))))));
      } else if (probe && probe.status !== "loading") {
        body.push(h("div", { class: "muted" }, t("wiz.no_patterns")));
      }
      body.push(h("details", { open: Boolean(row.manual.value.trim()) || !patterns.length },
        h("summary", { class: "faint" }, t("wiz.advanced")), h("div", { class: "field", style: { "margin-top": "6px" } }, row.manual, h("span", { class: "help" }, t("wiz.manual_help")))));
    }
    row.box.replaceChildren(...[h("div", { class: "col", style: { gap: "8px" } }, head, ...body)]);
  }

  return {
    node,
    /** Ask every source what it offers (once; "Retry" repeats one). */
    load() { for (const row of rows.values()) if (!row.probe) run(row); },
    /** {source: [patterns]} for the sources that have at least one pattern chosen. */
    value() {
      const out = {};
      for (const [name, row] of rows) {
        if (row.skipped && !row.source.primary) continue;
        const patterns = unique([...row.ticked, ...splitPatterns(row.manual.value)]);
        if (patterns.length) out[name] = patterns;
      }
      return out;
    },
    problems() {
      const value = this.value();
      return [...rows.values()].filter((row) => row.source.primary && !value[row.source.name]).map((row) => t("wiz.err_primary", { name: row.source.name }));
    },
    /** Patterns offered by each source's probe (the quick operation takes all of them). */
    offered() {
      return Object.fromEntries([...rows].map(([name, row]) => [name, row.probe && row.probe.result && row.probe.result.ok ? row.probe.result.patterns : []]));
    },
  };
}

// ---------------------------------------------------------------- time window

const pad = (n) => String(n).padStart(2, "0");

/** Value of a datetime-local input for a date (local time, minutes). */
function localInput(value) {
  const d = value ? new Date(value) : null;
  if (!d || Number.isNaN(d.getTime())) return "";
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

/** "Last N days" text of a window body or a stored scope. */
export function windowText(win) {
  if (win.days || win.window_days) return t("scope.window_days", { n: fmt.num(win.days || win.window_days) });
  return `${fmt.dt(win.time_from)} → ${fmt.dt(win.time_to)}`;
}

/** initial: a Scope (window_days / time_from / time_to) or nothing (rolling, 7 days). */
export function windowPicker(initial) {
  const name = `win-${Math.random().toString(36).slice(2, 8)}`;
  let mode = initial && !initial.window_days && initial.time_from ? "fixed" : "days";
  const days = h("input", { class: "input mono", type: "number", min: "1", max: "3650", step: "1", value: String((initial && initial.window_days) || 7), style: { width: "88px" }, "aria-label": t("wiz.days") });
  const from = h("input", { class: "input", type: "datetime-local", value: initial && initial.time_from ? localInput(initial.time_from) : "", "aria-label": t("wiz.from") });
  const to = h("input", { class: "input", type: "datetime-local", value: initial && initial.time_to ? localInput(initial.time_to) : "", "aria-label": t("wiz.to") });
  const sync = () => { days.disabled = mode !== "days"; from.disabled = mode !== "fixed"; to.disabled = mode !== "fixed"; };
  const radio = (value) => h("input", { type: "radio", name, checked: mode === value, onchange: () => { mode = value; sync(); } });
  sync();
  const node = h("div", { class: "col", style: { gap: "8px" } },
    h("label", { class: "check" }, radio("days"), t("wiz.last"), days, t("wiz.days_unit")),
    h("div", { class: "faint", style: { "margin-left": "20px" } }, t("wiz.rolling_help")),
    h("label", { class: "check" }, radio("fixed"), t("wiz.fixed")),
    h("div", { class: "row wrapping", style: { "margin-left": "20px" } }, from, h("span", { "aria-hidden": "true" }, "→"), to));
  return {
    node,
    /** Window body for the API; throws an Error with a readable message. */
    value() {
      if (mode === "days") {
        const n = Number(days.value);
        if (!Number.isInteger(n) || n < 1 || n > 3650) throw new Error(t("wiz.err_days"));
        return { days: n };
      }
      if (!from.value || !to.value) throw new Error(t("wiz.err_window_whole"));
      const start = new Date(from.value);
      const end = new Date(to.value);
      if (!(end > start)) throw new Error(t("wiz.err_window_order"));
      return { time_from: start.toISOString(), time_to: end.toISOString() };
    },
  };
}

// ---------------------------------------------------------------- allowed actions

/** Checkboxes of action kinds, all off unless `initial` has them. */
export function actionsPicker(kinds, initial = []) {
  const chosen = new Set(initial);
  const all = unique([...kinds, ...initial]);
  const node = h("div", { class: "col", style: { gap: "6px" } },
    all.length ? all.map((kind) => h("label", { class: "check" },
      h("input", { type: "checkbox", checked: chosen.has(kind), onchange: (event) => { if (event.target.checked) chosen.add(kind); else chosen.delete(kind); } }),
      h("span", { class: "mono" }, kind))) : h("div", { class: "muted" }, t("wiz.no_action_kinds")),
    ui.note(t("wiz.actions_note"), "", "lock"));
  return { node, value: () => [...chosen].sort() };
}

// ---------------------------------------------------------------- what a change does

/** {source: [patterns]} of a stored operation scope (the primary source's patterns are index_patterns). */
export function scopeSources(scope, primaryName) {
  return { [primaryName]: scope.index_patterns, ...(scope.sources || {}) };
}

const targets = (sources) => Object.entries(sources).flatMap(([source, patterns]) => patterns.map((pattern) => `${source}: ${pattern}`));

/** What a change from `scope` to the chosen values adds and removes. */
export function scopeDiff(scope, primaryName, sources, window, actions) {
  const before = new Set(targets(scopeSources(scope, primaryName)));
  const after = new Set(targets(sources));
  const oldActions = new Set(scope.allowed_actions || []);
  const newActions = new Set(actions);
  const was = windowText(scope);
  const now = windowText(window.days ? window : { time_from: window.time_from, time_to: window.time_to });
  return {
    added: [...after].filter((x) => !before.has(x)),
    removed: [...before].filter((x) => !after.has(x)),
    actionsAdded: [...newActions].filter((x) => !oldActions.has(x)),
    actionsRemoved: [...oldActions].filter((x) => !newActions.has(x)),
    window: was === now ? null : [was, now],
  };
}

export const diffEmpty = (diff) => !diff.added.length && !diff.removed.length && !diff.actionsAdded.length && !diff.actionsRemoved.length && !diff.window;

/** "adds: …, removes: …" as readable lines. */
export function diffNode(diff) {
  if (diffEmpty(diff)) return h("div", { class: "muted" }, t("scope.diff_none"));
  const line = (label, items, tone) => (items.length ? h("div", { class: "row wrapping top" }, h("span", { class: `fg-${tone}`, style: { "min-width": "90px" } }, label),
    h("span", { class: "row wrapping", style: { gap: "4px" } }, items.map((item) => h("span", { class: "chip mono" }, item)))) : null);
  return h("div", { class: "col", style: { gap: "6px" } },
    line(t("scope.diff_adds"), diff.added, "amber"),
    line(t("scope.diff_removes"), diff.removed, "green"),
    line(t("scope.diff_actions_adds"), diff.actionsAdded, "amber"),
    line(t("scope.diff_actions_removes"), diff.actionsRemoved, "green"),
    diff.window ? h("div", { class: "row wrapping" }, h("span", { style: { "min-width": "90px" } }, t("scope.diff_window")), h("span", { class: "mono" }, diff.window[0]), h("span", { "aria-hidden": "true" }, "→"), h("span", { class: "mono" }, diff.window[1])) : null);
}
