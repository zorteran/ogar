// Quality: golden-hunt eval runs compared with the saved baseline, and recurring hunts with
// the deterministic diff against their previous run. Read-only: both are driven from the CLI.

import * as api from "../api.js";
import { h, icon } from "../dom.js";
import { fmt, t, tn } from "../i18n.js";
import { short } from "../parts.js";
import * as ui from "../ui.js";

const TOKEN_REGRESSION = 0.25;

const mean = (list) => (list.length ? list.reduce((a, b) => a + b, 0) / list.length : 0);
const sum = (list) => list.reduce((a, b) => a + b, 0);
const signed = (ratio) => `${ratio > 0 ? "+" : ratio < 0 ? "−" : ""}${fmt.pct(Math.abs(ratio))}`;
const passTone = (rate) => (rate >= 1 ? "green" : rate >= 0.5 ? "amber" : "red");

/** Same signature as the harness: sorted statuses joined, duplicates kept, empty is "none". */
function verdictSignature(verdicts) {
  if (!verdicts || !verdicts.length) return "none";
  return [...verdicts].sort().join("+");
}

function tally(keys) {
  const out = {};
  for (const key of keys) out[key] = (out[key] || 0) + 1;
  return Object.fromEntries(Object.entries(out).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])));
}

function techniqueCounts(list) {
  const out = {};
  for (const score of list) for (const id of new Set(score.techniques || [])) out[id] = (out[id] || 0) + 1;
  return Object.fromEntries(Object.entries(out).sort((a, b) => a[0].localeCompare(b[0])));
}

/** Old result files predate the spread fields; derive them from the per-run scores. */
function ensureSpread(agg, scores) {
  const list = scores.filter((s) => s.id === agg.id);
  const findings = list.map((s) => Number(s.findings) || 0);
  return {
    ...agg,
    verdict_spread: agg.verdict_spread ?? tally(list.map((s) => verdictSignature(s.verdicts))),
    technique_spread: agg.technique_spread ?? techniqueCounts(list),
    findings_min: agg.findings_min ?? (findings.length ? Math.min(...findings) : 0),
    findings_max: agg.findings_max ?? (findings.length ? Math.max(...findings) : 0),
  };
}

function spreadCell(counts, runs) {
  const entries = Object.entries(counts || {});
  if (!entries.length || !runs) return h("span", { class: "faint" }, t("quality.spread.none"));
  const parts = [];
  entries.forEach(([key, n], i) => {
    if (i) parts.push(", ");
    parts.push(`${key === "none" ? t("quality.spread.none") : key} ${fmt.num(n)}/${fmt.num(runs)}`);
  });
  return h("span", { class: "mono wrap" }, parts);
}

function rangeCell(min, max) {
  if (min === null || min === undefined || max === null || max === undefined) return h("span", { class: "faint" }, "–");
  return h("span", { class: "mono" }, min === max ? fmt.num(min) : `${fmt.num(min)}–${fmt.num(max)}`);
}

/** Older runs may carry scores without aggregates: derive the same numbers from the scores. */
function aggregatesOf(run) {
  if (run.aggregates.length || !run.scores.length) return run.aggregates;
  const groups = new Map();
  for (const score of run.scores) {
    if (!groups.has(score.id)) groups.set(score.id, []);
    groups.get(score.id).push(score);
  }
  return [...groups].map(([id, list]) => {
    const tokens = list.map((s) => s.prompt_tokens + s.completion_tokens);
    return {
      id, runs: list.length, pass_rate: mean(list.map((s) => (s.passed ? 1 : 0))), verdict_ok_rate: mean(list.map((s) => (s.verdict_ok ? 1 : 0))),
      mean_recall: mean(list.map((s) => s.recall)), mean_tokens: mean(tokens), min_tokens: Math.min(...tokens), max_tokens: Math.max(...tokens),
      mean_queries: mean(list.map((s) => s.queries)), mean_rejected_ratio: mean(list.map((s) => s.rejected_ratio)), mean_seconds: mean(list.map((s) => s.seconds)),
      forced_close: list.filter((s) => s.forced_close).length, errors: list.filter((s) => s.error).length,
    };
  });
}

function missionLink(ctx, id, titles) {
  if (!id) return h("span", { class: "faint" }, "–");
  return titles[id] ? h("a", { class: "clip", href: ctx.hrefMission(id), title: titles[id] }, titles[id]) : ui.ref(short(id), id);
}

// ---------------------------------------------------------------- evals

function compare(agg, base, hasBaseline) {
  if (!hasBaseline) return { tags: [], delta: null };
  if (!base) return { tags: [ui.tag(t("quality.tag.new"), "blue", "plus")], delta: null };
  const tags = [];
  const delta = base.mean_tokens > 0 ? (agg.mean_tokens - base.mean_tokens) / base.mean_tokens : null;
  if (delta !== null && delta > TOKEN_REGRESSION) tags.push(ui.tag(t("quality.tag.tokens"), "amber", "warning"));
  if (agg.pass_rate < base.pass_rate) tags.push(ui.tag(t("quality.tag.pass"), "red", "cross"));
  return { tags, delta };
}

function scoreCard(ctx, score, titles) {
  return h("div", { class: "panel quality-score" },
    h("div", { class: "row wrapping" },
      score.passed ? ui.tag(t("quality.passed"), "green", "check") : ui.tag(t("quality.not_passed"), "red", "cross"),
      score.verdicts.length ? score.verdicts.map((v) => ui.badge("verdict", v)) : h("span", { class: "faint" }, t("quality.no_verdicts")),
      score.forced_close ? ui.tag(t("quality.forced_close"), "amber", "warning") : null),
    ui.kv([
      [t("quality.verdict_ok"), ui.badge("bool", String(score.verdict_ok))],
      [t("quality.recall"), fmt.pct(score.recall)],
      [t("quality.gap_ok"), ui.badge("bool", String(score.gap_ok))],
      [t("quality.findings"), fmt.num(score.findings)],
      [t("quality.techniques"), score.techniques && score.techniques.length
        ? h("span", { class: "mono wrap" }, score.techniques.join(", "))
        : h("span", { class: "faint" }, t("quality.spread.none"))],
      [t("quality.queries"), `${fmt.num(score.queries)} / ${t("quality.rejected_n", { n: fmt.num(score.queries_rejected), pct: fmt.pct(score.rejected_ratio) })}`],
      [t("quality.tokens"), h("span", { class: "mono" }, `${fmt.num(score.prompt_tokens)} + ${fmt.num(score.completion_tokens)} (${t("trace.cached", { n: fmt.num(score.cached_tokens || 0) })})`)],
      [t("quality.invalid_calls"), fmt.num(score.invalid_tool_calls)],
      [t("quality.wakes"), fmt.num(score.planner_wakes)],
      [t("quality.seconds"), `${fmt.num(Math.round(score.seconds * 10) / 10)} s`],
      [t("quality.mission"), score.mission_id ? missionLink(ctx, score.mission_id, titles) : null],
    ]),
    score.error ? ui.note([h("strong", {}, t("quality.error")), h("div", { class: "prose mono wrap" }, score.error)], "red", "cross") : null,
    score.reasons.length ? h("div", {}, h("h4", { class: "title", style: { "margin-bottom": "4px" } }, t("quality.reasons")), h("ul", { class: "list" }, score.reasons.map((r) => h("li", {}, h("span", { class: "grow wrap" }, r))))) : null);
}

function huntDrawer(ctx, run, id, titles, onClose) {
  const scores = run.scores.filter((s) => s.id === id);
  return ui.drawer({
    title: id, classification: run.classification, onClose,
    kicker: [h("span", { class: "faint" }, t("quality.scores_of")), h("span", { class: "mono faint" }, run.name)],
    body: scores.length ? h("div", { class: "col" }, scores.map((s) => scoreCard(ctx, s, titles))) : ui.note(t("quality.no_scores"), "", "info"),
  });
}

function evalsTab(ctx, data, titles) {
  const q = ctx.q;
  const runs = data.runs;
  if (!runs.length) {
    return ui.empty(t("quality.evals_empty"), t("quality.evals_empty_detail"), { icon: "quality", command: `ogar eval -o ${ctx.op.name}` });
  }
  const run = runs.find((r) => r.name === q.run) || runs[0];
  const aggs = aggregatesOf(run).map((a) => ensureSpread(a, run.scores));
  const baseline = data.baseline;
  const baseHunts = baseline ? baseline.hunts : {};
  const total = sum(aggs.map((a) => a.runs));
  const weighted = (key) => (total ? sum(aggs.map((a) => a[key] * a.runs)) / total : 0);

  const rows = aggs.map((a) => ({ id: a.id, agg: a, base: baseHunts[a.id] || null }));
  if (baseline) for (const id of Object.keys(baseHunts)) if (!aggs.some((a) => a.id === id)) rows.push({ id, agg: null, base: baseHunts[id] });

  const columns = [
    { label: t("quality.col.hunt"), sort: (r) => r.id, render: (r) => {
      const { tags } = r.agg ? compare(r.agg, r.base, Boolean(baseline)) : { tags: [ui.tag(t("quality.tag.not_run"), "grey", "clock")] };
      return h("span", { class: "row wrapping" }, h("span", { class: "mono" }, r.id), tags);
    } },
    { label: t("quality.col.runs"), cls: "fit num", sort: (r) => (r.agg ? r.agg.runs : null), render: (r) => (r.agg ? fmt.num(r.agg.runs) : h("span", { class: "faint" }, "–")) },
    { label: t("quality.col.pass"), cls: "fit", sort: (r) => (r.agg ? r.agg.pass_rate : null), render: (r) => (r.agg
      ? h("span", { class: "row" }, ui.meter(r.agg.pass_rate, passTone(r.agg.pass_rate)), h("span", { class: "mono" }, fmt.pct(r.agg.pass_rate)), r.base && r.agg.pass_rate < r.base.pass_rate ? h("span", { class: "faint mono", title: t("quality.baseline") }, `(${fmt.pct(r.base.pass_rate)})`) : null)
      : h("span", { class: "faint" }, "–")) },
    { label: t("quality.col.verdict_ok"), cls: "fit num", sort: (r) => (r.agg ? r.agg.verdict_ok_rate : null), render: (r) => (r.agg ? fmt.pct(r.agg.verdict_ok_rate) : "–") },
    { label: t("quality.col.verdicts"), sort: (r) => (r.agg ? Object.keys(r.agg.verdict_spread || {}).length : null), render: (r) => (r.agg ? spreadCell(r.agg.verdict_spread, r.agg.runs) : "–") },
    { label: t("quality.col.techniques"), sort: (r) => (r.agg ? Object.keys(r.agg.technique_spread || {}).length : null), render: (r) => (r.agg ? spreadCell(r.agg.technique_spread, r.agg.runs) : "–") },
    { label: t("quality.col.findings"), cls: "fit num", sort: (r) => (r.agg ? r.agg.findings_max : null), render: (r) => (r.agg ? rangeCell(r.agg.findings_min, r.agg.findings_max) : "–") },
    { label: t("quality.col.recall"), cls: "fit num", sort: (r) => (r.agg ? r.agg.mean_recall : null), render: (r) => (r.agg ? fmt.pct(r.agg.mean_recall) : "–") },
    { label: t("quality.col.tokens"), cls: "fit num", sort: (r) => (r.agg ? r.agg.mean_tokens : null), render: (r) => {
      if (!r.agg) return h("span", { class: "faint" }, "–");
      const { delta } = compare(r.agg, r.base, Boolean(baseline));
      return h("span", { class: "col", style: { "align-items": "flex-end" } },
        h("span", { class: "row", style: { "justify-content": "flex-end" } }, fmt.compact(r.agg.mean_tokens),
          delta === null ? null : h("span", { class: delta > TOKEN_REGRESSION ? "fg-amber" : "faint", title: t("quality.vs_baseline", { value: fmt.compact(r.base.mean_tokens) }) }, signed(delta))),
        h("span", { class: "faint mono", title: t("quality.spread.tokens") }, `${fmt.compact(r.agg.min_tokens)}–${fmt.compact(r.agg.max_tokens)}`));
    } },
    { label: t("quality.col.queries"), cls: "fit num", sort: (r) => (r.agg ? r.agg.mean_queries : null), render: (r) => (r.agg ? fmt.num(Math.round(r.agg.mean_queries * 10) / 10) : "–") },
    { label: t("quality.col.rejected"), cls: "fit num", sort: (r) => (r.agg ? r.agg.mean_rejected_ratio : null), render: (r) => (r.agg ? fmt.pct(r.agg.mean_rejected_ratio) : "–") },
    { label: t("quality.col.seconds"), cls: "fit num", sort: (r) => (r.agg ? r.agg.mean_seconds : null), render: (r) => (r.agg ? fmt.num(Math.round(r.agg.mean_seconds)) : "–") },
    { label: t("quality.col.forced"), cls: "fit num", sort: (r) => (r.agg ? r.agg.forced_close : null), render: (r) => (r.agg ? (r.agg.forced_close ? h("span", { class: "fg-amber" }, fmt.num(r.agg.forced_close)) : fmt.num(0)) : "–") },
    { label: t("quality.col.errors"), cls: "fit num", sort: (r) => (r.agg ? r.agg.errors : null), render: (r) => (r.agg ? (r.agg.errors ? h("span", { class: "fg-red" }, fmt.num(r.agg.errors)) : fmt.num(0)) : "–") },
  ];

  const close = () => ctx.setQuery({ hunt: null });
  if (q.hunt && aggs.some((a) => a.id === q.hunt)) ctx.drawer(huntDrawer(ctx, run, q.hunt, titles, close));
  else if (q.hunt) ctx.drawer(ui.drawer({ title: q.hunt, classification: run.classification, onClose: close, body: ui.note(t("quality.no_scores"), "amber", "warning") }));

  return [
    h("div", { class: "toolbar" },
      h("label", { class: "faint", for: "q-run" }, t("quality.run")),
      ui.select(runs.map((r) => ({ value: r.name, label: `${r.name} · ${r.model}` })), run.name, (value) => ctx.setQuery({ run: value === runs[0].name ? null : value, hunt: null }), { id: "q-run", dataset: { fkey: "run" } }),
      h("span", { class: "chip mono" }, run.model), ui.classification(run.classification)),
    baseline
      ? ui.note([h("strong", {}, t("quality.baseline")), " ", t("quality.baseline_info", { model: baseline.model, date: fmt.dt(baseline.created_at), repeat: baseline.repeat }), " ", t("quality.baseline_rules", { pct: Math.round(TOKEN_REGRESSION * 100) })], "", "info")
      : ui.note([t("quality.no_baseline"), " ", h("code", { class: "mono" }, "ogar eval --save-baseline")], "amber", "warning"),
    h("div", { class: "stats", style: { margin: "12px 0" } },
      ui.stat(t("quality.stat.hunts"), fmt.num(aggs.length)),
      ui.stat(t("quality.stat.runs"), fmt.num(total)),
      ui.stat(t("quality.stat.pass"), fmt.pct(weighted("pass_rate")), { tone: aggs.length ? passTone(weighted("pass_rate")) : null }),
      ui.stat(t("quality.stat.tokens"), fmt.compact(weighted("mean_tokens"))),
      ui.stat(t("quality.stat.seconds"), `${fmt.num(Math.round(weighted("mean_seconds")))} s`)),
    aggs.length || rows.length
      ? ui.table(columns, rows, { key: (r) => r.id, selected: q.hunt, label: t("quality.evals"), onOpen: (r) => { if (r.agg) ctx.setQuery({ hunt: r.id }); } })
      : ui.empty(t("quality.run_empty"), t("quality.run_empty_detail"), { icon: "quality", compact: true }),
    h("div", { class: "faint", style: { "margin-top": "8px" } }, t("quality.evals_note")),
  ];
}

// ---------------------------------------------------------------- schedules

function diffList(label, items, tone, glyph) {
  return items.length ? h("div", {}, h("h4", { class: "title", style: { "margin-bottom": "4px" } }, label),
    h("ul", { class: "list" }, items.map((x) => h("li", {}, h("span", { class: `fg-${tone}` }, icon(glyph)), h("span", { class: "grow wrap" }, x))))) : null;
}

function diffView(diff) {
  const parts = [
    diffList(t("quality.diff.verdicts"), diff.verdict_changes, "amber", "half"),
    diffList(t("quality.diff.new_findings"), diff.new_findings, "red", "finding"),
    diffList(t("quality.diff.gone_findings"), diff.gone_findings, "grey", "check"),
    diffList(t("quality.diff.new_entities"), diff.new_entities, "amber", "plus"),
    diffList(t("quality.diff.gone_entities"), diff.gone_entities, "grey", "close"),
  ].filter(Boolean);
  return h("div", { class: "col" },
    h("div", { class: "row wrapping" },
      diff.changed ? ui.tag(t("quality.diff.changed"), "amber", "warning") : ui.tag(t("quality.diff.unchanged"), "grey", "check"),
      h("span", { class: "faint" }, t("quality.diff.against", { title: diff.previous_title })), ui.classification(diff.classification)),
    parts,
    diff.still_present.length ? h("details", {}, h("summary", { class: "faint" }, t("quality.diff.still", { n: diff.still_present.length })),
      h("ul", { class: "list" }, diff.still_present.map((x) => h("li", {}, h("span", { class: "grow wrap" }, x))))) : null);
}

function schedulesTab(ctx, schedules, titles) {
  if (!schedules.length) {
    return ui.empty(t("quality.sched_empty"), t("quality.sched_empty_detail"), { icon: "clock", command: `ogar schedule add -o ${ctx.op.name}` });
  }
  const columns = [
    { label: t("quality.sched.mission"), render: (s) => missionLink(ctx, s.mission_id, titles) },
    { label: t("quality.sched.every"), cls: "fit num", sort: (s) => s.interval_hours, render: (s) => t("quality.hours", { n: fmt.num(s.interval_hours) }) },
    { label: t("quality.sched.window"), cls: "fit num", sort: (s) => s.window_hours, render: (s) => t("quality.hours", { n: fmt.num(s.window_hours) }) },
    { label: t("quality.sched.enabled"), cls: "fit", sort: (s) => (s.enabled ? 1 : 0), render: (s) => (s.enabled ? ui.tag(t("quality.sched.on"), "green", "check") : ui.tag(t("quality.sched.off"), "grey", "blocked")) },
    { label: t("quality.sched.last_run"), cls: "fit", sort: (s) => s.last_run_at || "", render: (s) => ui.time(s.last_run_at) },
    { label: t("quality.sched.last_mission"), render: (s) => missionLink(ctx, s.last_mission_id, titles) },
    { label: t("quality.sched.by"), cls: "fit", render: (s) => h("span", { class: "row" }, ui.actor(s.created_by), ui.time(s.created_at)) },
    ...(ui.classificationMarks() ? [{ label: t("quality.sched.class"), cls: "fit", render: (s) => ui.classification(s.classification) }] : []),
  ];
  return [
    ui.note(t("quality.sched_cli"), "", "info"),
    h("div", { style: { "margin-top": "12px" } }, ui.table(columns, schedules, { key: (s) => s.id, label: t("quality.schedules") })),
    h("div", { class: "col", style: { "margin-top": "16px" } }, schedules.filter((s) => s.last_mission_id).map((s) =>
      ui.panel(t("quality.diff.title", { title: titles[s.mission_id] || short(s.mission_id) }),
        ui.loader(() => api.get(`/api/missions/${s.last_mission_id}/diff`, 30), diffView, {
          lines: 3, onError: (error) => (error.status === 404 ? ui.note(t("quality.diff.none"), "", "info") : null),
        }),
        h("a", { href: ctx.hrefMission(s.last_mission_id) }, t("quality.sched.last_mission"))))),
  ];
}

// ---------------------------------------------------------------- view

export function view(ctx) {
  const tab = ctx.q.tab === "schedules" ? "schedules" : "evals";
  const base = `/api/operations/${ctx.op.id}`;
  const titlesOf = (missions) => Object.fromEntries(missions.map((m) => [m.id, m.title]));
  const body = tab === "evals"
    ? ui.loader(() => Promise.all([api.get("/api/evals", 60), api.get(`${base}/missions`)]), ([data, missions]) => evalsTab(ctx, data, titlesOf(missions)), { lines: 10 })
    : ui.loader(() => Promise.all([api.get(`${base}/schedules`, 15), api.get(`${base}/missions`)]), ([schedules, missions]) => schedulesTab(ctx, schedules, titlesOf(missions)), { lines: 6 });
  return [
    ui.viewHead({ title: t("nav.quality"), sub: t("quality.sub"), classification: ctx.op.classification }),
    ui.tabs([{ id: "evals", label: t("quality.evals"), icon: "quality" }, { id: "schedules", label: t("quality.schedules"), icon: "clock" }], tab,
      (id) => ctx.setQuery({ tab: id === "evals" ? null : id, hunt: null, run: null }), t("nav.quality")),
    h("div", { style: { "margin-top": "12px" } }, body),
  ];
}
