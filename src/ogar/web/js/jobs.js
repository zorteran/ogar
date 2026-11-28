// Analyst-started jobs (IOC sweep, baseline, detection engineering): starting them, the
// "running jobs" chip of the top bar and the panel with results. Jobs live in server memory
// only, so nothing here is persisted in the browser; the list is reloaded from the API.

import * as api from "./api.js";
import { DISPOSITIONS, SKIP_REASONS, skipText, stateTag, verdictBadge } from "./alerts.js";
import { emit, on } from "./bus.js";
import { $, clear, h, icon } from "./dom.js";
import { fmt, t, tk } from "./i18n.js";
import * as router from "./router.js";
import * as ui from "./ui.js";

const RUNNING_POLL_MS = 3000; // jobs list, only while one runs
const EVENTS_POLL_MS = 6000; // operation events, while idle: a job started elsewhere shows up here
const SHOWN = 12;
const RULE_KINDS = ["auto", "elastic", "suricata"];

const state = { op: null, jobs: [], known: new Map(), lastEvent: 0, timer: null, ticks: 0, busy: false };

const running = () => state.jobs.filter((job) => job.status === "running");
const current = (id) => state.op !== null && state.op.id === id;

// ---------------------------------------------------------------- store: events, polling

/** Follow the jobs of one operation (null stops). Called by the shell on every render. */
export function watch(op) {
  if (state.op && op && state.op.id === op.id) {
    state.op = op;
    return;
  }
  clearInterval(state.timer);
  Object.assign(state, { op, jobs: [], known: new Map(), lastEvent: 0, timer: null, ticks: 0, busy: false });
  paintChip();
  if (!op) return;
  state.timer = setInterval(tick, RUNNING_POLL_MS);
  start(op.id);
}

async function start(id) {
  try {
    const head = await api.get(`/api/operations/${id}/events?limit=1`, 0);
    if (current(id)) state.lastEvent = head.length ? head[0].id : 0;
  } catch {
    /* the offline banner covers this */
  }
  if (current(id)) await load(true);
}

async function load(quiet = false) {
  const op = state.op;
  if (!op || state.busy) return;
  state.busy = true;
  try {
    const jobs = await api.get(`/api/operations/${op.id}/jobs`, 0);
    if (!current(op.id)) return;
    const finished = jobs.filter((job) => job.status !== "running" && state.known.get(job.id) === "running");
    state.jobs = jobs;
    state.known = new Map(jobs.map((job) => [job.id, job.status]));
    publish();
    if (!quiet) {
      for (const job of finished) {
        const failed = job.status === "failed";
        const kind = tk("jobs.kind", job.kind);
        if (queueBusy(job.result)) ui.toast(busyText(job.result), "error");
        else ui.toast(failed ? t("jobs.toast_failed", { kind }) : t("jobs.toast_done", { kind }), failed ? "error" : "");
      }
    }
    if (finished.length) emit("refresh", "/api/"); // sightings, candidates and baselines changed
  } catch {
    /* the offline banner covers this */
  } finally {
    state.busy = false;
  }
}

async function tick() {
  const op = state.op;
  if (!op || document.hidden || api.isOffline()) return;
  if (running().length) return load();
  state.ticks += 1;
  if (state.ticks % (EVENTS_POLL_MS / RUNNING_POLL_MS) !== 0) return;
  try {
    const events = await api.get(`/api/operations/${op.id}/events?after=${state.lastEvent}&limit=50`, 0);
    if (!current(op.id) || !events.length) return;
    state.lastEvent = Math.max(state.lastEvent, ...events.map((event) => event.id));
    if (events.some((event) => String(event.kind).startsWith("job."))) await load();
  } catch {
    /* the offline banner covers this */
  }
}

function publish() {
  paintChip();
  emit("jobs", null);
}

// ---------------------------------------------------------------- starting

function startError(error) {
  if (error.status === 403) return t("jobs.err_forbidden");
  const detail = error.detail || error.message;
  return error.status === 409 || error.status === 422 ? `${t("jobs.err_not_started")}: ${detail}` : detail;
}

/** POST a job. Toasts the outcome; on failure the error is toasted and thrown (dialogs show it too). */
export async function startJob(ctx, body) {
  try {
    const job = await api.post(`/api/operations/${ctx.op.id}/jobs`, body);
    if (current(ctx.op.id)) {
      state.jobs = [job, ...state.jobs.filter((other) => other.id !== job.id)];
      state.known.set(job.id, job.status);
      publish();
    }
    ui.toast(t("jobs.started", { kind: tk("jobs.kind", job.kind) }));
    return job;
  } catch (error) {
    ui.toast(startError(error), "error");
    throw error;
  }
}

/** Button that runs discovery of the operation's sources (what ``ogar discover -o`` does); the
 *  jobs chip follows it and the screen reloads when it finishes. Analyst role. */
export function discoveryButton(ctx, attrs = {}) {
  const button = ui.gated(ctx, "analyst", ui.button(t("jobs.discovery_run"), { glyph: "refresh", title: t("jobs.discovery_help"), ...attrs }));
  button.addEventListener("click", () => {
    if (button.disabled) return;
    button.disabled = true;
    startJob(ctx, { kind: "discovery" }).catch(() => {}).finally(() => { if (ctx.can("analyst")) button.disabled = false; });
  });
  return button;
}

/** Button that reads the host inventory from the configured directories (lead role). */
export function inventorySyncButton(ctx, attrs = {}) {
  const button = ui.gated(ctx, "lead", ui.button(t("jobs.inventory_sync_run"), { glyph: "refresh", title: t("jobs.inventory_sync_help"), ...attrs }));
  button.addEventListener("click", () => {
    if (button.disabled) return;
    button.disabled = true;
    startJob(ctx, { kind: "inventory_sync" }).catch(() => {}).finally(() => { if (ctx.can("lead")) button.disabled = false; });
  });
  return button;
}

/** Sources of the operation's environment (names), [] when unknown. */
async function sourceNames(ctx) {
  try {
    const envs = await api.get("/api/environments", 300);
    const env = envs.find((e) => e.name === ctx.op.environment);
    return env ? env.sources.map((s) => s.name) : [];
  } catch {
    return [];
  }
}

/**
 * Source picker, shown only when the environment has more than one source.
 * mode "multi": checkboxes, all ticked = no restriction; value() is undefined or a list.
 * mode "one": a select whose first choice means "decide from the evidence"; value() is a name or undefined.
 */
function sourcePicker(ctx, mode) {
  const box = h("div", { hidden: true });
  let read = () => undefined;
  sourceNames(ctx).then((names) => {
    if (names.length < 2) return;
    box.hidden = false;
    if (mode === "one") {
      const select = ui.select([{ value: "", label: t("jobs.source_evidence") }, ...names.map((n) => ({ value: n, label: n }))], "", () => {}, { "aria-label": t("jobs.source") });
      read = () => select.value || undefined;
      clear(box, ui.field(t("jobs.source"), select, t("jobs.source_help_one")));
      return;
    }
    const inputs = names.map((name) => ({ name, label: ui.check(h("span", { class: "mono" }, name), { ariaLabel: name, checked: true }) }));
    read = () => {
      const picked = inputs.filter((x) => x.label.querySelector("input").checked).map((x) => x.name);
      if (!picked.length) throw new Error(t("jobs.err_no_source"));
      return picked.length === names.length ? undefined : picked;
    };
    clear(box, h("div", { class: "field" }, h("label", {}, t("jobs.sources")),
      h("div", { class: "col", style: { gap: "6px" }, role: "group", "aria-label": t("jobs.sources") },
        inputs.map((x) => x.label)),
      h("span", { class: "help" }, t("jobs.sources_help"))));
  });
  return { node: box, value: () => read() };
}

/** Dialog shared by the three entry points: note, fields, a body builder, inline errors. */
function jobDialog(ctx, { title, note, fields, confirmLabel, build }) {
  const slot = h("div", { "aria-live": "polite" });
  let dialog = null;
  let submit = null;
  const send = async () => {
    slot.replaceChildren();
    let body;
    try {
      body = build();
    } catch (error) {
      slot.replaceChildren(ui.errorBox(error));
      return;
    }
    submit.disabled = true;
    try {
      await startJob(ctx, body);
      dialog.close();
    } catch (error) {
      submit.disabled = false;
      slot.replaceChildren(ui.errorBox(error));
    }
  };
  submit = ui.button(confirmLabel, { kind: "primary", glyph: "play", onclick: send });
  dialog = ui.dialog({
    title,
    wide: true,
    body: h("div", { class: "col", style: { gap: "12px" } }, ui.note(note, "", "info"), fields, slot),
    actions: [ui.button(t("action.cancel"), { onclick: () => dialog.close() }), submit],
  });
  return dialog;
}

export function sweepDialog(ctx) {
  const picker = sourcePicker(ctx, "multi");
  return jobDialog(ctx, {
    title: t("jobs.sweep_title"),
    note: t("jobs.sweep_note"),
    fields: picker.node,
    confirmLabel: t("jobs.start"),
    build: () => {
      const sources = picker.value();
      return { kind: "ioc_sweep", ...(sources ? { sources } : {}) };
    },
  });
}

export function baselineDialog(ctx) {
  const scope = ctx.op.scope;
  const label = h("input", { class: "input", value: "reference", maxlength: "64", required: true, autofocus: true, style: { width: "100%" } });
  const from = h("input", { class: "input", type: "datetime-local" });
  const to = h("input", { class: "input", type: "datetime-local" });
  const picker = sourcePicker(ctx, "multi");
  return jobDialog(ctx, {
    title: t("jobs.baseline_title"),
    note: t("jobs.baseline_note"),
    fields: [
      ui.field(t("jobs.baseline_label"), label, t("jobs.baseline_label_help")),
      h("div", { class: "field" }, h("label", {}, t("jobs.baseline_window")),
        h("div", { class: "row wrapping" }, from, h("span", { "aria-hidden": "true" }, "→"), to),
        h("span", { class: "help" }, t("jobs.baseline_window_help", { window: fmt.window(scope.time_from, scope.time_to) }))),
      picker.node,
    ],
    confirmLabel: t("jobs.start"),
    build: () => {
      const name = label.value.trim();
      if (!name) throw new Error(t("jobs.err_label"));
      const body = { kind: "baseline", label: name };
      if (from.value || to.value) {
        if (!from.value || !to.value) throw new Error(t("jobs.err_window_whole"));
        const start = new Date(from.value);
        const end = new Date(to.value);
        if (!(end > start)) throw new Error(t("jobs.err_window_order"));
        body.time_from = start.toISOString();
        body.time_to = end.toISOString();
      }
      const sources = picker.value();
      return sources ? { ...body, sources } : body;
    },
  });
}

/** Detection engineering from a finding: rule kind, optional hint, source (default: from the evidence). */
export function detectionDialog(ctx, finding, missionId) {
  let kind = "auto";
  const hint = h("textarea", { class: "textarea", rows: "4", maxlength: "2000", placeholder: t("jobs.detection_hint_placeholder"), style: { width: "100%" } });
  const picker = sourcePicker(ctx, "one");
  const choices = h("div", { class: "col", style: { gap: "6px" }, role: "radiogroup", "aria-label": t("jobs.detection_kind") },
    RULE_KINDS.map((value) => ui.check(h("span", { class: "col", style: { gap: "2px" } }, h("span", {}, tk("jobs.rule", value)), h("span", { class: "muted" }, tk("jobs.rule_desc", value))), {
      type: "radio", name: "job-rule-kind", value, style: { "align-items": "flex-start" }, ariaLabel: `${tk("jobs.rule", value)}: ${tk("jobs.rule_desc", value)}`,
      checked: value === kind, onchange: () => { kind = value; },
    })));
  return jobDialog(ctx, {
    title: t("jobs.detection_title"),
    note: t("jobs.detection_note", { actor: ctx.session.actor }),
    fields: [
      h("strong", { class: "wrap" }, finding.props.title),
      h("div", { class: "field" }, h("label", {}, t("jobs.detection_kind")), choices),
      ui.field(t("jobs.detection_hint"), hint, t("jobs.detection_hint_help")),
      picker.node,
    ],
    confirmLabel: t("jobs.detection_start"),
    build: () => {
      const body = { kind: "detection", mission_id: missionId, finding: finding.ref, rule_kind: kind };
      const text = hint.value.trim();
      if (text) body.hint = text;
      const source = picker.value();
      if (source) body.source = source;
      return body;
    },
  });
}

// ---------------------------------------------------------------- chip

function paintChip() {
  const node = $("jobs-chip");
  if (!node) return;
  const active = running().length;
  node.classList.toggle("on", active > 0);
  clear(node, icon("play"), h("span", { class: "topbar-optional" }, t("jobs.chip")), active ? ui.count(active, true) : null);
  node.title = active ? t("jobs.chip_running", { n: active }) : t("jobs.chip_title");
}

/** Button for the top bar; the shell puts it there on every paint. */
export function chip() {
  const node = h("button", { class: "btn", id: "jobs-chip", type: "button", onclick: openPanel });
  setTimeout(paintChip, 0);
  return node;
}

// ---------------------------------------------------------------- panel

function link(href, text, attrs = {}) {
  return h("a", { ...attrs, href, onclick: () => ui.closeDialog() }, text);
}

const opHref = (screen, query) => router.href(["o", state.op.name, screen], query);

function statusTag(job) {
  if (job.status === "running") return ui.tag(t("jobs.status.running"), "blue", "dots");
  if (job.status === "failed") return ui.tag(t("jobs.status.failed"), "red", "cross");
  return ui.tag(t("jobs.status.done"), "green", "check");
}

function paramLine(job) {
  const p = job.params || {};
  if (job.kind === "baseline") return p.label || "";
  if (job.kind === "alert_triage") return p.incident ? t("jobs.alerts.incident", { id: String(p.incident).slice(0, 8) }) : p.group ? String(p.group).slice(0, 8) : p.limit ? t("jobs.alerts.limit", { n: p.limit }) : "";
  if (job.kind === "alert_sync" || job.kind === "discovery" || job.kind === "inventory_sync") return "";
  if (job.kind === "detection") return [p.finding, p.rule_kind && tk("jobs.rule", p.rule_kind), p.source].filter(Boolean).join(" · ");
  return (p.sources || []).join(", ");
}

function sweepResult(job) {
  const r = job.result;
  const columns = [
    { label: t("intel.col.type"), cls: "fit", sort: (s) => s.ioc_type, render: (s) => h("span", { class: "chip mono" }, s.ioc_type) },
    { label: t("intel.col.value"), sort: (s) => s.value, render: (s) => h("span", { class: "clip mono", title: s.value }, s.value) },
    { label: t("jobs.sweep.count"), cls: "fit num", sort: (s) => s.count, render: (s) => fmt.num(s.count) },
    { label: t("jobs.sweep.where"), render: (s) => h("span", { class: "clip mono", title: s.where }, s.where) },
    { label: t("nav.ledger"), cls: "fit", render: (s) => link(opHref("ledger", { row: s.ledger_id }), t("action.open")) },
  ];
  return [
    ui.kv([
      [t("jobs.sweep.swept"), fmt.num(r.swept)],
      [t("jobs.sweep.queries"), fmt.num(r.queries)],
      [t("jobs.sweep.skipped"), r.skipped_inactive ? fmt.num(r.skipped_inactive) : null],
      [t("jobs.sweep.mission"), r.mission_id ? link(router.href(["o", state.op.name, "m", r.mission_id]), t("action.open")) : null],
    ]),
    r.sightings.length
      ? ui.table(columns, r.sightings, { key: (s) => `${s.ledger_id}${s.value}${s.where}`, label: t("jobs.sweep.hits") })
      : ui.note(t("jobs.sweep.no_hits"), "", "info"),
    r.notes.length ? h("div", {}, h("h3", { class: "title", style: { "margin-bottom": "4px" } }, t("jobs.notes")), h("ul", { class: "list" }, r.notes.map((text) => h("li", {}, h("div", { class: "grow wrap muted" }, text))))) : null,
  ];
}

function baselineResult(job) {
  const r = job.result;
  const sources = Object.entries(r.sources);
  return [
    ui.kv([[t("jobs.baseline.label"), h("span", { class: "mono" }, r.label)], [t("detections.bt.window"), h("span", { class: "mono" }, fmt.window(r.window_from, r.window_to))]]),
    sources.map(([name, part]) => {
      const rows = Object.entries(part.sections).map(([section, data]) => ({ section, ...data }));
      const skipped = Object.entries(part.skipped);
      return h("div", { class: "col", style: { gap: "6px" } },
        h("h3", { class: "title" }, h("span", { class: "chip mono" }, icon("database"), name)),
        rows.length ? ui.table([
          { label: t("jobs.baseline.section"), cls: "fit", sort: (x) => x.section, render: (x) => h("span", { class: "mono" }, x.section) },
          { label: t("jobs.baseline.keys"), cls: "fit num", sort: (x) => x.keys, render: (x) => fmt.num(x.keys) },
          { label: t("jobs.baseline.top"), render: (x) => h("span", { class: "row wrapping" }, x.top.map(([key, n]) => h("span", { class: "chip mono", title: String(key) }, `${key} × ${fmt.num(n)}`))) },
        ], rows, { key: (x) => x.section, label: name }) : ui.note(t("jobs.baseline.no_sections"), "violet", "eyeoff"),
        skipped.length ? h("ul", { class: "list" }, skipped.map(([section, reason]) => h("li", {},
          ui.tag(t("jobs.baseline.skipped"), "violet", "eyeoff"), h("span", { class: "mono" }, section), h("div", { class: "grow wrap muted" }, reason)))) : null);
    }),
  ];
}

function detectionResult(job) {
  const r = job.result;
  const b = r.backtest;
  const yesNo = (value) => (value ? ui.tag(t("detections.yes"), "green", "check") : ui.tag(t("detections.no"), "grey", "blocked"));
  const line = (icon_, tone, text) => h("li", {}, h("span", { class: `fg-${tone}` }, icon(icon_)), h("div", { class: "grow wrap" }, text));
  return [
    ui.kv([
      [t("jobs.detection.name"), h("span", { class: "mono wrap" }, r.slug)],
      [t("detections.col.kind"), h("span", { class: "chip mono" }, r.kind)],
      [t("jobs.source"), r.source ? h("span", { class: "chip mono" }, r.source) : null],
      [t("jobs.detection.files"), fmt.num(r.files.length)],
    ]),
    h("div", {}, h("h3", { class: "title", style: { "margin-bottom": "4px" } }, t("detections.validation")),
      h("ul", { class: "list" },
        r.validation.checks.map((text) => line("check", "green", text)),
        r.validation.skipped.map((text) => line("blocked", "grey", h("span", { class: "muted" }, text))),
        r.validation.notes.map((text) => line("info", "blue", text)))),
    h("div", {}, h("h3", { class: "title", style: { "margin-bottom": "4px" } }, t("detections.backtest")),
      ui.kv([
        [t("detections.bt.total"), h("span", { class: "mono" }, fmt.num(b.total_hits))],
        [t("detections.bt.on_entities"), h("span", { class: "mono" }, fmt.num(b.hits_on_finding_entities))],
        [t("detections.bt.other"), h("span", { class: "mono" }, fmt.num(b.other_hits))],
        [t("detections.bt.fp_ratio"), h("span", { class: "mono" }, b.fp_ratio === null || b.fp_ratio === undefined ? "–" : fmt.pct(b.fp_ratio))],
        [t("detections.bt.fires"), yesNo(b.fires_on_attack)],
        [t("detections.bt.quiet"), yesNo(b.quiet_on_baseline)],
        b.note ? [t("detections.bt.note"), h("span", { class: "muted wrap" }, b.note)] : null,
      ])),
    h("div", {}, ui.linkButton(t("nav.detections"), opHref("detections", { c: r.ref }), { glyph: "detections", class: "small", onclick: () => ui.closeDialog() })),
  ];
}

/** A queue run the server refused: another run holds the alert queue (``code: queue_busy``). */
function queueBusy(r) {
  return !!r && (r.code === "queue_busy" || r.busy === true);
}

function busyText(r) {
  const held = r.held_by;
  if (held && held.job_id) return t("jobs.alerts.busy_job", { job: String(held.job_id).slice(0, 8), kind: tk("jobs.kind", held.kind) });
  return t("jobs.alerts.busy_other");
}

function busyNote(r) {
  return ui.note(busyText(r), "amber", "clock");
}

function alertSyncPart(r, withLink = true) {
  return [
    r.busy ? busyNote(r) : ui.kv([
      [t("jobs.alerts.groups"), fmt.num(r.groups)],
      [t("jobs.alerts.new"), fmt.num(r.new)],
      [t("jobs.alerts.updated"), fmt.num(r.updated)],
      [t("jobs.alerts.reopened"), r.reopened ? fmt.num(r.reopened) : null],
      [t("jobs.alerts.incidents"), r.incidents ? fmt.num(r.incidents) : null],
      [t("jobs.alerts.sieve"), r.dispositions && Object.values(r.dispositions).some((n) => n)
        ? h("span", { class: "row wrapping", style: { gap: "4px" } }, DISPOSITIONS.filter((d) => r.dispositions[d]).map((d) => h("span", { class: "chip", title: tk("alerts.disposition_hint", d) }, `${fmt.num(r.dispositions[d])} ${tk("alerts.disposition", d)}`)))
        : null],
      [t("jobs.sweep.queries"), fmt.num(r.queries)],
    ]),
    (r.warnings || []).map((text) => ui.note(text, "amber", "warning")),
    r.errors && r.errors.length ? h("div", {}, h("h3", { class: "title", style: { "margin-bottom": "4px" } }, t("jobs.alerts.errors")),
      h("ul", { class: "list" }, r.errors.map((text) => h("li", {}, h("span", { class: "fg-red" }, icon("cross")), h("div", { class: "grow wrap" }, text))))) : null,
    !r.busy && !r.groups && !(r.errors && r.errors.length) ? ui.note(t("jobs.alerts.none"), "", "info") : null,
    withLink && !r.busy ? h("div", {}, ui.linkButton(t("nav.alerts"), opHref("alerts"), { glyph: "alerts", class: "small", onclick: () => ui.closeDialog() })) : null,
  ];
}

function alertSyncResult(job) {
  return alertSyncPart(job.result);
}

function alertTriageResult(job) {
  const r = job.result;
  if (r.busy) return busyNote(r);
  const missionLink = (id) => (id ? link(router.href(["o", state.op.name, "m", id]), t("action.open")) : h("span", { class: "faint" }, "–"));
  const incidents = [
    { label: t("alerts.col.signature"), render: (x) => h("span", { class: "row", style: { "flex-wrap": "nowrap", gap: "6px" } },
      h("a", { class: "clip", href: opHref("alerts", { g: x.groups[0] }), title: x.signatures.join("\n"), onclick: () => ui.closeDialog() }, x.signatures[0]),
      x.size > 1 ? h("span", { class: "chip", title: x.signatures.join("\n") }, t("alerts.incident_size", { n: x.size })) : null) },
    { label: t("alerts.col.entity"), cls: "fit", render: (x) => (x.entity ? h("span", { class: "chip mono" }, x.entity) : h("span", { class: "faint" }, "–")) },
    { label: t("alerts.col.verdict"), cls: "fit", render: (x) => (x.state === "failed" ? stateTag("failed") : verdictBadge(x.verdict, x.verdict_reason)) },
    { label: t("alerts.col.mission"), cls: "fit", render: (x) => missionLink(x.mission_id) },
  ];
  const done = [
    { label: t("alerts.col.signature"), sort: (x) => x.signature.toLowerCase(), render: (x) => h("a", { class: "clip", href: opHref("alerts", { g: x.ref }), title: x.signature, onclick: () => ui.closeDialog() }, x.signature) },
    { label: t("alerts.col.entity"), cls: "fit", render: (x) => (x.entity ? h("span", { class: "chip mono" }, x.entity) : h("span", { class: "faint" }, "–")) },
    { label: t("alerts.col.verdict"), cls: "fit", render: (x) => (x.state === "failed" ? stateTag("failed") : verdictBadge(x.verdict, x.verdict_reason)) },
    { label: t("alerts.col.mission"), cls: "fit", render: (x) => missionLink(x.mission_id) },
  ];
  const skipped = SKIP_REASONS.map((reason) => [reason, r.skipped.filter((x) => x.reason === reason)])
    .concat([...new Set(r.skipped.map((x) => x.reason))].filter((reason) => !SKIP_REASONS.includes(reason)).map((reason) => [reason, r.skipped.filter((x) => x.reason === reason)]))
    .filter(([, rows]) => rows.length);
  const failed = r.triaged.filter((x) => x.error);
  return [
    ui.kv([[t("jobs.alerts.budget"), h("span", { class: "mono" }, t("jobs.alerts.budget_value", { used: fmt.num(r.day_used), max: fmt.num(r.day_max) }))]]),
    r.sync ? h("div", { class: "col", style: { gap: "6px" } }, h("h3", { class: "title" }, t("jobs.alerts.sync_part")), alertSyncPart(r.sync, false)) : null,
    (r.incidents || []).length
      ? ui.table(incidents, r.incidents, { key: (x) => x.incident, label: t("jobs.alerts.triaged_incidents") })
      : r.triaged.length
        ? ui.table(done, r.triaged, { key: (x) => x.group, label: t("jobs.alerts.triaged") })
        : ui.note(t("jobs.alerts.none_triaged"), "", "info"),
    r.sieved ? ui.note(t("jobs.alerts.sieved", { n: fmt.num(r.sieved) }), "violet", "eyeoff") : null,
    (r.proposed_facts || []).length
      ? ui.note([t("jobs.alerts.proposed_facts", { n: fmt.num(r.proposed_facts.length) }), " ", link(opHref("knowledge", { state: "proposed" }), t("jobs.alerts.proposed_open"))], "amber", "knowledge")
      : null,
    failed.length ? h("ul", { class: "list" }, failed.map((x) => h("li", {}, h("span", { class: "fg-red" }, icon("cross")), h("div", { class: "grow wrap" }, h("strong", {}, x.signature), h("div", { class: "mono muted wrap" }, x.error))))) : null,
    skipped.length ? h("div", {}, h("h3", { class: "title", style: { "margin-bottom": "4px" } }, t("jobs.alerts.skipped", { n: r.skipped.length })),
      h("ul", { class: "list" }, skipped.map(([reason, rows]) => h("li", { class: "top" },
        h("div", { class: "grow col", style: { gap: "4px" } },
          h("div", {}, h("strong", {}, `${fmt.num(rows.length)} × `), h("span", { class: "wrap" }, skipText(reason))),
          h("div", { class: "row wrapping", style: { gap: "4px" } }, rows.slice(0, 6).map((x) => h("a", { class: "chip", href: opHref("alerts", { g: x.ref }), title: `${x.signature}${x.entity ? ` · ${x.entity}` : ""}`, onclick: () => ui.closeDialog() }, x.signature.length > 36 ? `${x.signature.slice(0, 35)}…` : x.signature)),
            rows.length > 6 ? h("span", { class: "faint" }, `+${rows.length - 6}`) : null))))) ) : null,
    h("div", {}, ui.linkButton(t("nav.alerts"), opHref("alerts"), { glyph: "alerts", class: "small", onclick: () => ui.closeDialog() })),
  ];
}

function discoveryResult(job) {
  const r = job.result;
  const rows = Object.entries(r.sources || {}).map(([name, s]) => ({ name, ...s }));
  const num = (value) => h("span", { class: "mono" }, fmt.num(value || 0));
  return [
    ui.kv([[t("jobs.discovery.assets_created"), num(r.assets && r.assets.created)], [t("jobs.discovery.assets_updated"), num(r.assets && r.assets.updated)]]),
    rows.length ? ui.table([
      { label: t("scope.source"), cls: "fit", render: (s) => h("span", { class: "chip mono" }, icon("database"), s.name) },
      { label: t("jobs.discovery.streams"), cls: "fit num", render: (s) => num(s.streams) },
      { label: t("jobs.discovery.data_sources"), cls: "fit num", render: (s) => num(s.data_sources) },
      { label: t("jobs.discovery.fields"), cls: "fit num", render: (s) => num(s.fields) },
      { label: t("jobs.discovery.sensors"), cls: "fit num", render: (s) => num(s.sensors) },
      { label: t("jobs.discovery.clusters"), cls: "fit num", render: (s) => (s.disconnected_clusters || []).length ? h("span", { class: "fg-violet", title: s.disconnected_clusters.join(", ") }, `${fmt.num(s.remote_clusters)} (${t("jobs.discovery.disconnected", { n: s.disconnected_clusters.length })})`) : num(s.remote_clusters) },
      { label: t("jobs.discovery.rules"), cls: "fit num", render: (s) => num(s.rules) },
    ], rows, { key: (s) => s.name, label: t("jobs.kind.discovery") }) : ui.note(t("jobs.discovery.none"), "violet", "eyeoff"),
    rows.flatMap((s) => (s.warnings || []).map((text) => ui.note(`${s.name}: ${text}`, "amber", "warning"))),
  ];
}

function inventorySyncResult(job) {
  const r = job.result;
  return [
    ui.kv([
      [t("jobs.inventory.expected"), h("span", { class: "mono" }, fmt.num(r.total_expected))],
      [t("jobs.inventory.computers"), h("span", { class: "mono" }, fmt.num(r.computers))],
      [t("jobs.inventory.new"), r.new_hosts && r.new_hosts.length ? h("span", { class: "mono" }, fmt.num(r.new_hosts.length)) : null],
      [t("jobs.inventory.disappeared"), r.disappeared_hosts && r.disappeared_hosts.length ? h("span", { class: "mono" }, fmt.num(r.disappeared_hosts.length)) : null],
      [t("jobs.inventory.excluded"), r.excluded && r.excluded.length ? h("span", { class: "mono" }, fmt.num(r.excluded.length)) : null],
    ]),
    (r.directories || []).map((d) => (d.ok
      ? h("div", { class: "row wrapping" }, ui.tag(t("jobs.inventory.dir_ok"), "green", "check"), h("span", { class: "mono" }, d.name), h("span", { class: "faint" }, t("jobs.inventory.dir_counts", { computers: fmt.num(d.computers), stale: fmt.num(d.stale) })), d.truncated ? ui.tag(t("jobs.inventory.truncated"), "amber", "warning") : null)
      : ui.note([h("strong", {}, d.name), ": ", h("span", { class: "mono wrap" }, d.error || "?")], "red", "cross"))),
    (r.notes || []).map((text) => ui.note(text, "amber", "warning")),
    h("div", {}, ui.linkButton(t("nav.environment"), opHref("environment"), { glyph: "environment", class: "small", onclick: () => ui.closeDialog() })),
  ];
}

function resultBody(job) {
  if (job.status === "running") return ui.note(t("jobs.running_note"), "blue", "dots");
  if (job.status === "failed") return ui.note([h("strong", {}, t("jobs.failed")), h("div", { class: "prose mono wrap", style: { "margin-top": "4px" } }, job.error || "–")], "red", "cross");
  if (!job.result) return h("div", { class: "muted" }, t("jobs.no_result"));
  if (job.kind === "baseline") return baselineResult(job);
  if (job.kind === "detection") return detectionResult(job);
  if (job.kind === "alert_sync") return alertSyncResult(job);
  if (job.kind === "alert_triage") return alertTriageResult(job);
  if (job.kind === "discovery") return discoveryResult(job);
  if (job.kind === "inventory_sync") return inventorySyncResult(job);
  return sweepResult(job);
}

function jobCard(job, open) {
  const took = job.finished_at ? fmt.ms(new Date(job.finished_at) - new Date(job.created_at)) : null;
  return h("details", {
    class: "trace-run", open: open.has(job.id), dataset: { job: job.id },
    ontoggle: (event) => { if (event.target.open) open.add(job.id); else open.delete(job.id); },
  },
  h("summary", { class: "row wrapping" }, icon("chevron"), statusTag(job), h("strong", {}, tk("jobs.kind", job.kind)), h("span", { class: "muted trunc" }, paramLine(job)),
    h("span", { class: "spacer" }), took ? h("span", { class: "mono faint" }, took) : null, ui.actor(job.actor), ui.time(job.created_at, "rel")),
  h("div", { class: "job-body" }, resultBody(job)));
}

export function openPanel() {
  if (ui.dialogOpen() || !state.op) return;
  const open = new Set(state.jobs.filter((job) => job.status === "failed").slice(0, 1).map((job) => job.id));
  const list = h("div", { class: "trace", "aria-live": "polite" });
  const paint = () => clear(list,
    state.jobs.length ? state.jobs.slice(0, SHOWN).map((job) => jobCard(job, open)) : ui.empty(t("jobs.empty"), t("jobs.empty_detail"), { icon: "play", compact: true }),
    state.jobs.length > SHOWN ? h("div", { class: "faint" }, t("jobs.more", { n: state.jobs.length - SHOWN })) : null);
  const off = on("jobs", () => (document.contains(list) ? paint() : off()));
  paint();
  load(true);
  ui.dialog({
    title: t("jobs.title"), wide: true,
    body: h("div", { class: "col", style: { gap: "12px" } }, ui.note(t("jobs.memory_note"), "", "info"), list),
    actions: [ui.button(t("action.close"), { onclick: ui.closeDialog })],
  });
}
