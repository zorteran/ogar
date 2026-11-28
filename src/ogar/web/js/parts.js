// Domain pieces shared by several screens: ledger rows, evidence preview, agent trace, hunt
// node helpers.

import * as api from "./api.js";
import { h, icon } from "./dom.js";
import { fmt, t, tk } from "./i18n.js";
import * as ui from "./ui.js";

// ---------------------------------------------------------------- hunt nodes

/** One-line text of a hunt node, whatever its kind. */
export function nodeText(node) {
  const p = node.props || {};
  return p.title || p.statement || p.text || p.description || node.ref;
}

export const short = (id) => String(id || "").replace(/-/g, "").slice(0, 8);

export function nodeIcon(kind) {
  return { hypothesis: "diamond", intent: "intent", observation: "eye", finding: "finding", gap: "eyeoff", lead: "lead", note: "note", detection_candidate: "detections", emulation_result: "play", detection_feedback: "chat" }[kind] || "circle";
}

// ---------------------------------------------------------------- ledger

export function queryStatus(row) {
  return [
    ui.badge("qstatus", row.status),
    row.incomplete_clusters && row.incomplete_clusters.length ? ui.blind(t("ledger.incomplete")) : null,
    row.warnings && row.warnings.length ? ui.tag(t("ledger.warnings"), "amber", "warning") : null,
  ];
}

/** Ledger table. options: {selected, onOpen(row), missions: {id: title} | null, ctx} */
export function ledgerTable(rows, options = {}) {
  const columns = [
    { label: t("ledger.col.time"), cls: "fit", render: (r) => ui.time(r.created_at), sort: (r) => r.created_at },
    { label: t("ledger.col.status"), cls: "fit", render: (r) => h("span", { class: "row" }, queryStatus(r)), sort: (r) => r.status },
    { label: t("ledger.col.source"), cls: "fit", render: (r) => h("span", { class: "mono" }, r.source || "–"), sort: (r) => r.source },
    { label: t("ledger.col.query"), render: (r) => h("span", { class: "clip mono", title: r.query_text }, r.query_text) },
    { label: t("ledger.col.hits"), cls: "fit num", render: (r) => (r.hit_count === null || r.hit_count === undefined ? h("span", { class: "faint" }, "–") : fmt.num(r.hit_count)), sort: (r) => r.hit_count },
    { label: t("ledger.col.ms"), cls: "fit num opt", render: (r) => (r.duration_ms === null || r.duration_ms === undefined ? h("span", { class: "faint" }, "–") : fmt.num(r.duration_ms)), sort: (r) => r.duration_ms },
    { label: t("ledger.col.evidence"), cls: "fit opt", render: (r) => (r.evidence_ref ? h("span", { class: "mono muted" }, r.evidence_ref.slice(0, 10)) : h("span", { class: "faint" }, "–")) },
  ];
  if (options.missions) {
    columns.splice(3, 0, {
      label: t("ledger.col.mission"), cls: "fit opt",
      render: (r) => (r.mission_id ? h("a", { class: "clip", style: { "max-width": "200px" }, href: options.ctx.hrefMission(r.mission_id), title: options.missions[r.mission_id] || r.mission_id }, options.missions[r.mission_id] || short(r.mission_id)) : h("span", { class: "faint" }, "–")),
    });
  }
  return ui.table(columns, rows, {
    key: (r) => r.id, selected: options.selected, onOpen: options.onOpen, label: t("nav.ledger"),
    empty: options.empty || ui.empty(t("ledger.empty"), t("ledger.empty_detail"), { icon: "ledger", compact: true }),
  });
}

/** Preview of a stored query result. Raw rows are for humans here, never for prompts. */
export function evidence(sha, rows = 50) {
  return ui.loader(() => api.get(`/api/evidence/${sha}?rows=${rows}`, 300), (data) => [
    h("div", { class: "row wrapping muted", style: { "margin-bottom": "6px" } },
      t("evidence.rows", { shown: fmt.num(data.rows.length), total: fmt.num(data.total) }),
      h("span", { class: "spacer" }), ui.ref(`sha256 ${sha.slice(0, 16)}…`, sha)),
    data.total ? ui.plainTable(data.columns, data.rows) : ui.note(t("evidence.zero"), "", "info"),
  ], { lines: 5, onError: (error) => (error.status === 404 ? ui.note(t("evidence.missing"), "amber", "warning") : null) });
}

/** Everything about one query: what was asked, where, what came back, why it was rejected. */
export function ledgerDetail(ctx, row, missions) {
  const rejected = row.status.startsWith("rejected");
  return [
    h("div", { class: "row wrapping" }, queryStatus(row), h("span", { class: "chip mono" }, row.language), ui.external(t("ledger.open_kibana"), row.deep_link)),
    row.incomplete_clusters && row.incomplete_clusters.length
      ? ui.note([h("strong", {}, t("ledger.incomplete_title")), " ", t("ledger.incomplete_text", { clusters: row.incomplete_clusters.join(", ") })], "violet", "eyeoff") : null,
    row.warnings && row.warnings.length
      ? ui.note([
        h("strong", {}, t(row.rows_may_be_missing ? "ledger.rows_dropped_title" : "ledger.warnings_title")), " ",
        row.rows_may_be_missing ? t("ledger.rows_dropped_text") : null,
        h("ul", { class: "prose mono", style: { "margin-top": "4px" } }, row.warnings.map((w) => h("li", {}, w))),
      ], "amber", "warning") : null,
    row.reject_reason ? ui.note([h("strong", {}, rejected ? tk("qstatus", row.status) : t("ledger.error")), h("div", { class: "prose mono", style: { "margin-top": "4px" } }, row.reject_reason)], rejected ? "amber" : "red", rejected ? "blocked" : "cross") : null,
    h("div", {}, h("h3", { class: "title", style: { "margin-bottom": "6px" } }, t("ledger.query")), ui.code(row.query_text, { label: t("ledger.query") })),
    ui.kv([
      [t("ledger.col.source"), h("span", { class: "mono" }, `${row.source || "–"} · ${row.backend}`)],
      [t("ledger.window"), row.time_from ? h("span", { class: "mono" }, `${fmt.dt(row.time_from)} → ${fmt.dt(row.time_to)}`) : null],
      [t("ledger.col.hits"), row.hit_count === null || row.hit_count === undefined ? null : fmt.num(row.hit_count)],
      [t("ledger.duration"), row.duration_ms === null || row.duration_ms === undefined ? null : fmt.ms(row.duration_ms)],
      [t("ledger.actor"), ui.actor(row.actor)],
      [t("ledger.col.mission"), row.mission_id ? h("a", { href: ctx.hrefMission(row.mission_id, { tab: "ledger", row: row.id }) }, (missions && missions[row.mission_id]) || short(row.mission_id)) : null],
      [t("ledger.executed"), ui.time(row.created_at, "dt")],
      [t("ledger.id"), ui.ref(row.id)],
      [t("ledger.hash"), ui.ref(`${row.query_hash.slice(0, 16)}…`, row.query_hash)],
    ]),
    row.evidence_ref ? h("div", {}, h("h3", { class: "title", style: { "margin-bottom": "6px" } }, t("evidence.title")), evidence(row.evidence_ref)) : null,
  ];
}

export function ledgerDrawer(ctx, row, missions, onClose) {
  return ui.drawer({
    title: t("ledger.row_title", { ref: row.ref || short(row.id) }),
    kicker: [h("span", { class: "faint" }, t("nav.ledger")), ui.time(row.created_at, "dt")],
    classification: row.classification, onClose, body: ledgerDetail(ctx, row, missions),
  });
}

// ---------------------------------------------------------------- agent trace

/** Steps of agents: one row per LLM call or tool call, grouped by run. */
export function traceList(steps) {
  if (!steps.length) return ui.empty(t("trace.empty"), t("trace.empty_detail"), { icon: "trace", compact: true });
  const runs = [];
  for (const step of steps) {
    const last = runs[runs.length - 1];
    if (last && last.run_id === step.run_id) last.steps.push(step);
    else runs.push({ run_id: step.run_id, role: step.role, intent_id: step.intent_id, steps: [step] });
  }
  return h("div", { class: "trace" }, runs.map((run) => {
    const prompt = run.steps.reduce((n, s) => n + s.prompt_tokens, 0);
    const completion = run.steps.reduce((n, s) => n + s.completion_tokens, 0);
    const cached = run.steps.reduce((n, s) => n + (s.cached_tokens || 0), 0);
    const failed = run.steps.filter((s) => !s.ok).length;
    return h("details", { class: "trace-run", open: runs.length <= 3 },
      h("summary", { class: "row" },
        icon("chevron"), h("span", { class: "badge tone-blue" }, tk("agent", run.role)),
        run.intent_id ? h("span", { class: "chip mono", title: t("trace.intent") }, short(run.intent_id)) : null,
        h("span", { class: "muted" }, t("trace.steps", { n: run.steps.length })),
        failed ? ui.tag(t("trace.failed", { n: failed }), "red", "cross") : null,
        h("span", { class: "spacer" }),
        h("span", { class: "mono faint", title: t("trace.tokens_title") }, `${fmt.compact(prompt)} + ${fmt.compact(completion)} tok (${t("trace.cached", { n: fmt.compact(cached) })})`),
        ui.time(run.steps[0].created_at)),
      h("ol", { class: "trace-steps" }, run.steps.map((step) =>
        h("li", { class: ["trace-step", step.ok ? "" : "bad"] },
          h("div", { class: "row wrapping" },
            step.kind === "tool" ? h("span", { class: "chip mono" }, icon("arrowright"), step.tool_name) : h("span", { class: "chip" }, icon("chat"), "LLM"),
            step.ok ? null : ui.tag(t("trace.error"), "red", "cross"),
            h("span", { class: "spacer" }),
            step.prompt_tokens || step.completion_tokens ? h("span", { class: "mono faint" }, `${fmt.num(step.prompt_tokens)} + ${fmt.num(step.completion_tokens)} tok (${t("trace.cached", { n: fmt.num(step.cached_tokens || 0) })})`) : null,
            h("span", { class: "mono faint" }, fmt.ms(step.duration_ms)), h("span", { class: "mono faint" }, fmt.time(step.created_at))),
          step.tool_args && Object.keys(step.tool_args).length ? h("details", {}, h("summary", { class: "faint" }, t("trace.args")), ui.json(step.tool_args)) : null,
          step.text ? h("div", { class: "prose mono trace-text" }, step.text) : null))));
  }));
}
