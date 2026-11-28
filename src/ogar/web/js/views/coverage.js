// ATT&CK coverage matrix: tactics as columns, techniques as cells, four layers (telemetry,
// rules, hunts, gaps). The matrix is built once per render; cells are plain buttons.

import * as api from "../api.js";
import { h, icon } from "../dom.js";
import { focusButton } from "../focus.js";
import { fmt, t, tk, tn } from "../i18n.js";
import * as ui from "../ui.js";

const TACTIC_ORDER = [
  "reconnaissance", "resource-development", "initial-access", "execution", "persistence", "privilege-escalation",
  "defense-evasion", "stealth", "defense-impairment", "credential-access", "discovery", "lateral-movement",
  "collection", "command-and-control", "exfiltration", "impact",
];
const LAYERS = ["telemetry", "rules", "hunts", "gaps"];
// A hunt only "confirms" a technique when an analyst rated one of its findings confirmed.
const RESULT_TONE = {
  confirmed: "red", supported_unreviewed: "amber", supported_dismissed: "grey",
  inconclusive: "amber", refuted: "green", testing: "blue", none: "grey",
};
const RESULT_ICON = {
  confirmed: "diamond", supported_unreviewed: "diamond", supported_dismissed: "blocked",
  inconclusive: "half", refuted: "circle", testing: "dots",
};
const SUPPORTED = ["confirmed", "supported_unreviewed", "supported_dismissed"];

/** Label of a hunt result: the three supported states have their own words, the rest is a verdict. */
const resultLabel = (result) => (SUPPORTED.includes(result) ? tk("coverage.result", result) : tk("verdict", result));
const resultBadge = (result) => ui.tag(resultLabel(result), RESULT_TONE[result] || "grey", RESULT_ICON[result] || "dots");

// Remembered scroll of the matrix: the view is rebuilt on every address change.
const scrollMemory = { op: null, left: 0, top: 0 };

const humanise = (slug) => (slug ? slug.replace(/-/g, " ").replace(/^./, (c) => c.toUpperCase()) : t("coverage.no_tactic"));
const isSub = (id) => id.includes(".");

function tacticRank(slug) {
  const index = TACTIC_ORDER.indexOf(slug);
  return index < 0 ? TACTIC_ORDER.length : index;
}

// ---------------------------------------------------------------- buckets per layer

const hasTelemetryGap = (row) => row.gaps.some((g) => g.startsWith("no host telemetry") || g.startsWith("no network telemetry"));

/** Bucket of a row in a layer: {id, glyph, tone}. Glyph and label always accompany the colour. */
function bucket(layer, row) {
  if (layer === "telemetry") {
    const required = [row.host, row.network].filter((f) => f.required);
    if (!required.length) return { id: "tel-na", glyph: null, tone: "grey" };
    const available = required.filter((f) => f.available).length;
    if (available === required.length) return { id: "tel-full", glyph: "check", tone: "green" };
    if (available > 0) return { id: "tel-partial", glyph: "half", tone: "amber" };
    return { id: "tel-none", glyph: "eyeoff", tone: "violet" };
  }
  if (layer === "rules") {
    if (row.rules.length) return { id: "rule", glyph: "check", tone: "green" };
    if (row.detection_candidates.length) return { id: "candidate", glyph: "detections", tone: "blue" };
    return { id: "norule", glyph: "circle", tone: "grey" };
  }
  if (layer === "hunts") {
    const result = RESULT_TONE[row.result] ? row.result : "none";
    return { id: `h-${result}`, glyph: RESULT_ICON[result] || null, tone: RESULT_TONE[result] };
  }
  if (!row.in_focus) return { id: "g-off", glyph: null, tone: "grey" };
  if (!row.gaps.length) return { id: "g-0", glyph: "check", tone: "green" };
  return row.gaps.length >= 3 ? { id: "g-many", glyph: null, tone: "amber" } : { id: "g-some", glyph: null, tone: "amber" };
}

const LEGEND = {
  telemetry: [["tel-full", "check", "green"], ["tel-partial", "half", "amber"], ["tel-none", "eyeoff", "violet"], ["tel-na", null, "grey"]],
  rules: [["rule", "check", "green"], ["candidate", "detections", "blue"], ["norule", "circle", "grey"]],
  hunts: [["h-confirmed", "diamond", "red"], ["h-supported_unreviewed", "diamond", "amber"], ["h-supported_dismissed", "blocked", "grey"], ["h-refuted", "circle", "green"], ["h-inconclusive", "half", "amber"], ["h-testing", "dots", "blue"], ["h-none", null, "grey"]],
  gaps: [["g-many", null, "amber"], ["g-some", null, "amber"], ["g-0", "check", "green"], ["g-off", null, "grey"]],
};

function legendLabel(id) {
  switch (id) {
    case "tel-full": return t("coverage.legend.tel_full");
    case "tel-partial": return t("coverage.legend.tel_partial");
    case "tel-none": return t("coverage.legend.tel_none");
    case "tel-na": return t("coverage.legend.tel_na");
    case "rule": return t("coverage.legend.rule");
    case "candidate": return t("coverage.legend.candidate");
    case "norule": return t("coverage.legend.norule");
    case "h-confirmed": case "h-supported_unreviewed": case "h-supported_dismissed":
    case "h-inconclusive": case "h-refuted": case "h-testing": case "h-none":
      return resultLabel(id.slice(2));
    case "g-many": return t("coverage.legend.g_many");
    case "g-some": return t("coverage.legend.g_some");
    case "g-0": return t("coverage.legend.g_0");
    default: return t("coverage.legend.g_off");
  }
}

function legend(layer, rows) {
  const counts = {};
  for (const row of rows) { const id = bucket(layer, row).id; counts[id] = (counts[id] || 0) + 1; }
  return h("div", { class: "legend cov-legend", role: "list", "aria-label": t("coverage.legend.title") },
    LEGEND[layer].map(([id, glyph, tone]) =>
      h("span", { class: "item cov-legend-item", role: "listitem" },
        h("span", { class: "cov-swatch", dataset: { b: id } }, glyph ? h("span", { class: `fg-${tone}` }, icon(glyph)) : null),
        legendLabel(id), h("b", {}, fmt.num(counts[id] || 0)))));
}

// ---------------------------------------------------------------- cell and matrix

function cell(row, layer, selected, onOpen) {
  const b = bucket(layer, row);
  const glyph = layer === "gaps" && row.in_focus && row.gaps.length
    ? h("span", { class: "row cov-glyph" }, hasTelemetryGap(row) ? h("span", { class: "fg-violet", title: t("coverage.legend.tel_none") }, icon("eyeoff")) : null, h("span", { class: "mono fg-amber", title: tn("coverage.gap_n", row.gaps.length) }, String(row.gaps.length)))
    : b.glyph ? h("span", { class: `cov-glyph fg-${b.tone}` }, icon(b.glyph)) : null;
  return h("button", {
    type: "button", class: ["cov-cell", isSub(row.technique_id) ? "sub" : "", row.in_focus ? "focus" : ""],
    dataset: { b: b.id, navItem: "1", fkey: `t-${row.technique_id}` }, tabindex: "-1",
    "aria-selected": selected ? "true" : "false", title: `${row.technique_id} ${row.name}`,
    onclick: () => onOpen(row),
  },
    h("span", { class: "cov-id" }, h("span", { class: "mono" }, row.technique_id), glyph),
    h("span", { class: "clamp cov-name", style: { "--lines": "2" } }, row.name));
}

function matrix(ctx, rows, layer, selectedId) {
  const columns = new Map();
  for (const row of rows) {
    for (const slug of row.tactics.length ? row.tactics : [""]) {
      if (!columns.has(slug)) columns.set(slug, []);
      columns.get(slug).push(row);
    }
  }
  const slugs = [...columns.keys()].sort((a, b) => (a === "" ? 1 : b === "" ? -1 : tacticRank(a) - tacticRank(b) || a.localeCompare(b)));
  const open = (row) => ctx.setQuery({ t: row.technique_id });
  const scroller = h("div", { class: "cov-scroll", tabindex: "0", role: "region", "aria-label": t("coverage.matrix_label"),
    onscroll: () => { scrollMemory.left = scroller.scrollLeft; scrollMemory.top = scroller.scrollTop; } },
    h("div", { class: "cov-matrix" }, slugs.map((slug) => {
      const list = columns.get(slug).sort((a, b) => a.technique_id.localeCompare(b.technique_id));
      return h("div", { class: "cov-col" },
        h("div", { class: "cov-head", title: slug }, h("span", { class: "cov-tactic" }, humanise(slug)), h("span", { class: "count" }, fmt.num(list.length))),
        h("div", { class: "cov-cells" }, list.map((row) => cell(row, layer, row.technique_id === selectedId, open))));
    })));
  if (scrollMemory.op === ctx.op.id) requestAnimationFrame(() => { scroller.scrollLeft = scrollMemory.left; scroller.scrollTop = scrollMemory.top; });
  else { scrollMemory.op = ctx.op.id; scrollMemory.left = 0; scrollMemory.top = 0; }
  return scroller;
}

// ---------------------------------------------------------------- drawer

function gapText(raw) {
  const at = raw.indexOf(": ");
  return at < 0 ? tk("coverage.gaptext", raw) : `${tk("coverage.gaptext", raw.slice(0, at))}: ${raw.slice(at + 2)}`;
}

function familyBlock(label, family) {
  const blind = family.required && !family.available;
  return h("div", { class: "cov-family" },
    h("h4", { class: "title" }, label),
    ui.kv([
      [t("coverage.required"), ui.badge("bool", String(family.required))],
      family.required ? [t("coverage.available"), blind ? ui.blind(t("coverage.no_telemetry")) : ui.badge("bool", String(family.available))] : null,
      family.datasets.length ? [t("coverage.datasets"), h("span", { class: "row wrapping" }, family.datasets.map((d) => h("span", { class: "chip mono" }, d)))] : null,
      family.sensors.length ? [t("coverage.sensors"), h("span", { class: "row wrapping" }, family.sensors.map((s) => h("span", { class: "chip mono" }, icon("sensor"), s)))] : null,
      family.missing_components.length ? [t("coverage.missing_components"), h("span", { class: "row wrapping" }, family.missing_components.map((c) => ui.blind(c)))] : null,
    ]));
}

function drawerFor(ctx, row, onClose) {
  const hunts = row.hunts.map((entry) => {
    const at = entry.lastIndexOf(": ");
    return at < 0 ? { title: entry, verdict: null } : { title: entry.slice(0, at), verdict: entry.slice(at + 2) };
  });
  const section = (title, body) => h("div", {}, h("h3", { class: "title", style: { "margin-bottom": "6px" } }, title), body);
  const bullet = (items, empty) => (items.length ? h("ul", { class: "list" }, items) : h("div", { class: "muted" }, empty));
  return ui.drawer({
    title: row.name,
    kicker: [h("span", { class: "chip mono" }, row.technique_id), ...row.tactics.map((s) => h("span", { class: "faint" }, humanise(s))), row.in_focus ? ui.tag(t("coverage.in_focus"), "accent", "diamond") : null],
    classification: ctx.op.classification, onClose,
    body: [
      ui.kv([
        [t("coverage.priority"), row.in_focus ? h("span", { class: "mono" }, fmt.num(Math.round(row.priority * 100) / 100)) : null],
        [t("coverage.actors"), row.actors.length ? h("span", { class: "row wrapping" }, row.actors.map((a) => h("span", { class: "chip" }, icon("user"), a))) : null],
        [t("coverage.reports"), row.in_reports ? tn("coverage.in_reports", row.in_reports) : null],
        [t("coverage.result"), resultBadge(RESULT_TONE[row.result] ? row.result : "none")],
      ]),
      SUPPORTED.includes(row.result) ? ui.note(tk("coverage.result_note", row.result), row.result === "supported_dismissed" ? "" : RESULT_TONE[row.result], RESULT_ICON[row.result]) : null,
      section(t("coverage.telemetry"), h("div", { class: "col" },
        familyBlock(t("coverage.host"), row.host), familyBlock(t("coverage.network"), row.network),
        row.unassessed_components.length ? ui.note([t("coverage.unassessed"), " ", row.unassessed_components.join(", ")], "violet", "eyeoff") : null)),
      section(t("coverage.rules"), bullet(row.rules.map((r) => h("li", {}, h("span", { class: "grow wrap" }, r))), t("coverage.no_rules"))),
      section(t("coverage.candidates"), [
        bullet(row.detection_candidates.map((c) => h("li", {}, h("span", { class: "grow wrap" }, c))), t("coverage.no_candidates")),
        row.detection_candidates.length ? h("div", { style: { "margin-top": "6px" } }, h("a", { href: ctx.href("detections") }, t("nav.detections"))) : null,
      ]),
      section(t("coverage.hunts"), bullet(hunts.map((x) => h("li", {}, h("span", { class: "grow wrap" }, x.title), x.verdict ? resultBadge(x.verdict) : null)), t("coverage.no_hunts"))),
      section(t("coverage.gaps"), bullet(row.gaps.map((g) => h("li", {}, h("span", { class: "grow wrap" }, gapText(g)))), t("coverage.no_gaps"))),
    ],
  });
}

// ---------------------------------------------------------------- stats

function stats(rows) {
  const withTelemetry = rows.filter((r) => ["tel-full", "tel-partial"].includes(bucket("telemetry", r).id)).length;
  return h("div", { class: "stats cov-stats" },
    ui.stat(t("coverage.stat.shown"), fmt.num(rows.length)),
    ui.stat(t("coverage.stat.telemetry"), fmt.num(withTelemetry)),
    ui.stat(t("coverage.stat.rules"), fmt.num(rows.filter((r) => r.rules.length).length)),
    ui.stat(t("coverage.stat.hunted"), fmt.num(rows.filter((r) => r.hunts.length).length)),
    ui.stat(t("coverage.stat.awaiting"), fmt.num(rows.filter((r) => r.result === "supported_unreviewed").length), { tone: rows.some((r) => r.result === "supported_unreviewed") ? "amber" : null }),
    ui.stat(t("coverage.stat.confirmed"), fmt.num(rows.filter((r) => r.result === "confirmed").length), { tone: rows.some((r) => r.result === "confirmed") ? "red" : null }));
}

// ---------------------------------------------------------------- download of Navigator layers

function layerDownloads(ctx) {
  const base = `/api/operations/${ctx.op.id}`;
  return h("div", { class: "row wrapping cov-layers" },
    h("span", { class: "faint" }, t("coverage.navigator")),
    LAYERS.map((name) => ui.button(tk("coverage.layer", name), { class: "small", glyph: "download", title: t("coverage.navigator_title"), onclick: async () => {
      try {
        const layers = await api.get(`${base}/coverage/layers`, 0);
        const layer = layers[name] || Object.values(layers)[0];
        ui.saveText(`${ctx.op.name}-${name}.json`, JSON.stringify(layer, null, 2), "application/json");
      } catch (error) {
        ctx.toast(error.detail || error.message, "error");
      }
    } })));
}

// ---------------------------------------------------------------- view

export function view(ctx) {
  const q = ctx.q;
  const base = `/api/operations/${ctx.op.id}`;
  const layer = LAYERS.includes(q.layer) ? q.layer : "telemetry";
  const allRequested = q.scope === "all";
  const close = () => ctx.setQuery({ t: null });
  const loadRows = async () => {
    if (allRequested) return { rows: await api.get(`${base}/coverage?all_techniques=true&limit=2000`, 60), auto: false };
    const focus = await api.get(`${base}/coverage`, 60);
    if (q.t && !focus.some((r) => r.technique_id === q.t)) return { rows: await api.get(`${base}/coverage?all_techniques=true&limit=2000`, 60), auto: true };
    return { rows: focus, auto: false };
  };
  const wantsAll = (auto) => allRequested || auto;

  const toolbar = h("div", { class: "toolbar" },
    ui.search(q.q, (value) => ctx.setQuery({ q: value || null }), t("coverage.filter")),
    ui.segmented([{ value: "focus", label: t("coverage.scope.focus") }, { value: "all", label: t("coverage.scope.all") }], allRequested ? "all" : "focus",
      (value) => ctx.setQuery({ scope: value === "all" ? "all" : null }), t("coverage.scope.title")),
    ui.segmented(LAYERS.map((name) => ({ value: name, label: tk("coverage.layer", name) })), layer, (value) => ctx.setQuery({ layer: value === "telemetry" ? null : value }), t("coverage.layer_title")),
    h("button", { class: "btn", type: "button", "aria-pressed": String(Boolean(q.gaps)), onclick: () => ctx.setQuery({ gaps: q.gaps ? null : 1 }) }, icon("eyeoff"), t("coverage.only_gaps")),
    allRequested ? h("button", { class: "btn", type: "button", "aria-pressed": String(Boolean(q.infocus)), onclick: () => ctx.setQuery({ infocus: q.infocus ? null : 1 }) }, icon("diamond"), t("coverage.only_focus")) : null);

  const body = ui.loader(loadRows, ({ rows: all, auto }) => {
    if (!all.length) {
      return ui.empty(t("coverage.empty"), t("coverage.empty_detail"), {
        icon: "coverage",
        action: h("div", { class: "row wrapping" }, focusButton(ctx, undefined, { kind: "primary" }),
          allRequested ? null : ui.button(t("coverage.show_all"), { glyph: "coverage", onclick: () => ctx.setQuery({ scope: "all" }) })),
      });
    }
    const needle = (q.q || "").toLowerCase();
    const rows = all.filter((r) =>
      (!needle || r.technique_id.toLowerCase().includes(needle) || r.name.toLowerCase().includes(needle) || r.actors.some((a) => a.toLowerCase().includes(needle)))
      && (!q.gaps || r.gaps.length) && (!(q.infocus && wantsAll(auto)) || r.in_focus));
    const selected = q.t ? all.find((r) => r.technique_id === q.t) : null;
    if (selected) ctx.drawer(drawerFor(ctx, selected, close));
    else if (q.t) ctx.drawer(ui.drawer({ title: q.t, classification: ctx.op.classification, onClose: close, body: ui.note(t("coverage.technique_missing"), "amber", "warning") }));
    return [
      auto ? ui.note([t("coverage.auto_all", { id: q.t })], "", "info") : null,
      stats(rows),
      h("div", { class: "cov-legend-row" }, legend(layer, rows), layerDownloads(ctx)),
      rows.length ? matrix(ctx, rows, layer, q.t) : ui.empty(t("state.no_match"), null, { compact: true, icon: "filter" }),
      h("div", { class: "faint", style: { "margin-top": "8px" } }, t("coverage.note")),
    ];
  }, { lines: 10 });

  return [ui.viewHead({ title: t("nav.coverage"), sub: t("coverage.sub"), classification: ctx.op.classification }), toolbar, body];
}
