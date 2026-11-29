// Approval gate queue: write actions requested by agents and analysts wait here for a lead.
// The lead must see everything that will be executed before deciding (docs/UX.md, task 3).

import * as api from "../api.js";
import { clear, h, icon } from "../dom.js";
import { fmt, t, tk, tn } from "../i18n.js";
import { markdown } from "../md.js";
import { actionTitle } from "../scope.js";
import * as ui from "../ui.js";

const STATUS_ORDER = ["pending", "executed", "failed", "rejected", "approved"];
const short = (id) => String(id || "").replace(/-/g, "").slice(0, 8);
const isText = (value) => typeof value === "string" && value !== "";
const list = (value) => (Array.isArray(value) ? value : []);

/** Pending first, then newest first. */
function ordered(actions) {
  return [...actions].sort((a, b) => {
    const pa = a.status === "pending" ? 0 : 1;
    const pb = b.status === "pending" ? 0 : 1;
    if (pa !== pb) return pa - pb;
    return String(b.requested_at || "").localeCompare(String(a.requested_at || ""));
  });
}

function matches(action, text, titles) {
  if (!text) return true;
  const needle = text.toLowerCase();
  const hay = [action.kind, action.summary, action.requested_by, action.decided_by, action.id, titles[action.mission_id], action.status, tk("action", action.status)];
  return hay.some((value) => value && String(value).toLowerCase().includes(needle));
}

// ---------------------------------------------------------------- parameters

/** File list of repo.commit: each path loads the file text by its sha256 into the viewer. */
function filesBlock(files) {
  const entries = Object.entries(files && typeof files === "object" ? files : {});
  if (!entries.length) return null;
  const viewer = h("div", { class: "act-viewer" });
  let open = null;
  const buttons = new Map();
  const show = (path, sha) => {
    open = open === path ? null : path;
    for (const [key, button] of buttons) button.setAttribute("aria-pressed", String(key === open));
    if (open === null) return clear(viewer);
    clear(viewer, ui.loader(
      () => api.get(`/api/artifacts/${encodeURIComponent(sha)}`, 300),
      (text) => h("div", { class: "col" }, h("div", { class: "faint mono wrap" }, path), ui.code(text, { nowrap: true, label: path })),
      {
        lines: 3,
        onError: (error) => {
          if (error.status === 404) return ui.note(t("actions.file_missing", { ref: sha.slice(0, 12) }), "amber", "warning");
          if (error.status === 415) return ui.note(t("actions.file_binary"), "amber", "warning");
          return null;
        },
      }));
  };
  return h("div", { class: "col" },
    h("ul", { class: "list" }, entries.map(([path, sha]) => {
      const button = h("button", { class: "linklike mono wrap", type: "button", "aria-pressed": "false", title: t("actions.show_file"), onclick: () => show(path, String(sha)) }, icon("reports"), path);
      buttons.set(path, button);
      return h("li", {}, h("div", { class: "grow" }, button), h("span", { class: "faint mono", title: String(sha) }, String(sha).slice(0, 12)));
    })),
    viewer);
}

/** Readable parts of the well-known parameter shapes. The raw JSON always follows them. */
function paramRows(ctx, params) {
  const p = params && typeof params === "object" ? params : {};
  const chips = (values) => h("span", { class: "row wrapping" }, values.map((value) => h("span", { class: "chip mono" }, String(value))));
  const rows = [];
  if (isText(p.host)) rows.push([t("actions.p.host"), h("span", { class: "chip mono" }, icon("host"), p.host)]);
  if (isText(p.executor)) rows.push([t("actions.p.executor"), h("span", { class: "chip mono" }, p.executor)]);
  if (isText(p.technique_id)) rows.push([t("actions.p.technique"), ui.technique(p.technique_id, ctx.op.name)]);
  if (isText(p.test_name)) rows.push([t("actions.p.test_name"), p.test_name]);
  if (isText(p.command)) rows.push([t("actions.p.command"), ui.code(p.command, { label: t("actions.p.command") })]);
  if (isText(p.cleanup)) rows.push([t("actions.p.cleanup"), ui.code(p.cleanup, { label: t("actions.p.cleanup") })]);
  if (isText(p.space)) rows.push([t("actions.p.space"), h("span", { class: "chip mono" }, p.space)]);
  if (isText(p.branch)) rows.push([t("actions.p.branch"), h("span", { class: "mono wrap" }, p.branch)]);
  if (isText(p.title)) rows.push([t("actions.p.title"), p.title]);
  if (list(p.labels).length) rows.push([t("actions.p.labels"), chips(p.labels)]);
  if (isText(p.description)) rows.push([t("actions.p.description"), markdown(p.description)]);
  if (list(p.tags).length) rows.push([t("actions.p.tags"), chips(p.tags)]);
  if (list(p.session_ids).length) rows.push([t("actions.p.sessions", { n: p.session_ids.length }), chips(p.session_ids)]);
  if (isText(p.rule_sha256)) rows.push([t("actions.p.rule"), h("span", { class: "mono wrap" }, p.rule_sha256)]);
  if (isText(p.candidate)) rows.push([t("actions.p.candidate"), h("a", { class: "mono", href: ctx.href("detections", { c: short(p.candidate) }) }, short(p.candidate))]);
  const files = filesBlock(p.files);
  if (files) rows.push([t("actions.p.files", { n: Object.keys(p.files).length }), files]);
  return rows;
}

/** Key parameters repeated in the confirmation dialog (no loaders, no buttons). */
function confirmRows(action) {
  const p = action.params && typeof action.params === "object" ? action.params : {};
  const rows = [[t("actions.kind"), h("span", { class: "chip mono" }, action.kind)], [t("actions.summary"), action.summary]];
  if (isText(p.host)) rows.push([t("actions.p.host"), h("span", { class: "mono" }, p.host)]);
  if (isText(p.technique_id)) rows.push([t("actions.p.technique"), h("span", { class: "mono" }, p.technique_id)]);
  if (isText(p.command)) rows.push([t("actions.p.command"), ui.code(p.command, { label: t("actions.p.command") })]);
  if (isText(p.branch)) rows.push([t("actions.p.branch"), h("span", { class: "mono wrap" }, p.branch)]);
  if (isText(p.title)) rows.push([t("actions.p.title"), p.title]);
  if (isText(p.space)) rows.push([t("actions.p.space"), h("span", { class: "mono" }, p.space)]);
  if (p.files && typeof p.files === "object" && Object.keys(p.files).length) {
    rows.push([t("actions.p.files", { n: Object.keys(p.files).length }), h("ul", { class: "plainlist mono" }, Object.keys(p.files).map((path) => h("li", { class: "wrap" }, path)))]);
  }
  if (list(p.tags).length) rows.push([t("actions.p.tags"), h("span", { class: "mono wrap" }, p.tags.join(", "))]);
  if (list(p.session_ids).length) rows.push([t("actions.p.sessions", { n: p.session_ids.length }), h("span", { class: "mono wrap" }, p.session_ids.join(", "))]);
  return rows;
}

// ---------------------------------------------------------------- preview (what is being approved)

const chipList = (values, cls = "chip mono") => (list(values).length ? h("span", { class: "row wrapping", style: { gap: "4px" } }, values.map((value) => h("span", { class: cls }, String(value)))) : null);

function kibanaPreview(ctx, p) {
  const threshold = p.threshold && typeof p.threshold === "object" ? p.threshold : null;
  return ui.kv([
    [t("actions.pv.rule_name"), h("strong", { class: "wrap" }, p.rule_name)],
    [t("actions.pv.enabled"), p.enabled ? ui.tag(t("actions.pv.enabled_on"), "red", "warning") : ui.tag(t("actions.pv.disabled"), "green", "blocked")],
    [t("actions.p.description"), p.description ? h("span", { class: "wrap" }, p.description) : null],
    [t("actions.pv.type"), h("span", { class: "row wrapping" }, h("span", { class: "chip mono" }, p.type), p.language ? h("span", { class: "chip mono" }, p.language) : null)],
    [t("actions.pv.query"), isText(p.query) ? ui.code(p.query, { label: t("actions.pv.query") }) : null],
    [t("actions.pv.index"), chipList(p.index)],
    [t("actions.pv.threshold"), threshold
      ? h("span", { class: "col", style: { gap: "2px" } },
        h("span", {}, t("actions.pv.threshold_value", { value: threshold.value, field: list(threshold.field).join(", ") || "–" })),
        list(threshold.cardinality).length ? h("span", { class: "faint" }, t("actions.pv.cardinality", { items: threshold.cardinality.map((c) => `${c.field} ≥ ${c.value}`).join(", ") })) : null)
      : null],
    [t("actions.pv.severity"), p.severity ? h("span", { class: "row wrapping" }, ui.severity(p.severity), p.risk_score !== null && p.risk_score !== undefined ? h("span", { class: "faint" }, t("actions.pv.risk", { n: p.risk_score })) : null) : null],
    [t("actions.pv.techniques"), list(p.techniques).length ? h("span", { class: "row wrapping" }, p.techniques.map((id) => ui.technique(id, ctx.op.name))) : null],
    [t("actions.pv.tactics"), chipList(p.tactics, "chip")],
    [t("actions.pv.schedule"), p.interval || p.from ? h("span", { class: "mono" }, t("actions.pv.schedule_value", { interval: p.interval || "–", from: p.from || "–" })) : null],
    [t("actions.p.space"), isText(p.space) ? h("span", { class: "chip mono" }, p.space) : null],
    [t("actions.pv.artifact"), isText(p.artifact_sha256) ? h("span", { class: "mono wrap" }, p.artifact_sha256) : null],
  ]);
}

function repoPreview(p) {
  const files = list(p.files);
  return [
    ui.kv([
      [t("actions.p.branch"), isText(p.branch) ? h("span", { class: "mono wrap" }, p.branch) : null],
      [t("actions.p.title"), isText(p.title) ? h("span", { class: "wrap" }, p.title) : null],
      [t("actions.pv.rule_path"), isText(p.rule_path) ? h("span", { class: "mono wrap" }, p.rule_path) : null],
    ]),
    files.length ? ui.table([
      { label: t("actions.pv.file"), render: (f) => h("span", { class: "mono wrap" }, f.path) },
      { label: t("actions.pv.size"), cls: "fit num", render: (f) => h("span", { class: "mono" }, fmt.num(f.size)) },
      { label: "sha256", cls: "fit", render: (f) => h("span", { class: "mono", title: f.sha256 }, String(f.sha256 || "").slice(0, 12)) },
    ], files, { label: t("actions.pv.files") }) : null,
    isText(p.rule_toml) ? h("div", {}, h("div", { class: "faint", style: { "margin-bottom": "4px" } }, t("actions.pv.rule_toml")), ui.code(p.rule_toml, { nowrap: true, label: t("actions.pv.rule_toml") }),
      p.rule_toml_truncated ? h("div", { style: { "margin-top": "6px" } }, ui.note(t("actions.pv.toml_truncated"), "amber", "warning")) : null) : null,
  ];
}

function emulationPreview(ctx, p) {
  const prereqs = list(p.prerequisites);
  return [
    p.cleanup_skipped || p.has_prerequisites || p.fetches_remote
      ? ui.note([
        p.has_prerequisites ? h("div", {}, h("strong", {}, t("actions.pv.warn_prereq"))) : null,
        p.fetches_remote ? h("div", {}, h("strong", {}, t("actions.pv.warn_fetch"))) : null,
        p.cleanup_skipped ? h("div", {}, h("strong", {}, t("actions.pv.warn_cleanup")), p.cleanup_note ? [" ", h("span", { class: "mono wrap" }, p.cleanup_note)] : null) : null,
      ], "amber", "warning") : null,
    ui.kv([
      [t("actions.p.host"), isText(p.host) ? h("span", { class: "chip mono" }, icon("host"), p.host) : null],
      [t("actions.p.technique"), isText(p.technique_id) ? ui.technique(p.technique_id, ctx.op.name) : null],
      [t("actions.p.test_name"), isText(p.test_name) ? h("span", { class: "wrap" }, p.test_name) : null],
      [t("actions.pv.guid"), isText(p.test_guid) ? h("span", { class: "mono wrap" }, p.test_guid) : null],
      [t("actions.p.executor"), isText(p.executor) ? h("span", { class: "chip mono" }, p.executor) : null],
      [t("actions.pv.scenario"), isText(p.scenario) ? h("span", { class: "wrap" }, p.scenario) : null],
      [t("actions.p.command"), isText(p.command) ? ui.code(p.command, { label: t("actions.p.command") }) : null],
      [t("actions.p.cleanup"), p.cleanup_skipped ? ui.tag(t("actions.pv.cleanup_skipped"), "amber", "warning") : isText(p.cleanup) ? ui.code(p.cleanup, { label: t("actions.p.cleanup") }) : isText(p.cleanup_note) ? h("span", { class: "muted wrap" }, p.cleanup_note) : null],
    ]),
    prereqs.length ? h("div", {}, h("div", { class: "faint", style: { "margin-bottom": "4px" } }, t("actions.pv.prereqs", { n: prereqs.length })),
      h("ul", { class: "list" }, prereqs.map((item) => h("li", { class: "top" }, h("div", { class: "grow col", style: { gap: "4px" } },
        h("span", { class: "wrap" }, item.description || "–"),
        isText(item.check) ? ui.code(item.check, { label: t("actions.pv.prereq_check") }) : null,
        isText(item.executor) ? h("span", { class: "chip mono" }, item.executor) : null))))) : null,
  ];
}

/** What the approver is approving, computed by the server from the stored artefacts (not from the
 *  requester's summary). Null for kinds without a preview. */
function previewBlock(ctx, action) {
  const pv = action.preview;
  if (!pv) return null;
  if (pv.error) return ui.panel(t("actions.pv.title"), ui.note([h("strong", {}, t("actions.pv.unreadable")), " ", h("span", { class: "mono wrap" }, pv.error)], "red", "cross"));
  let body = null;
  if (action.kind === "kibana.rule_create") body = kibanaPreview(ctx, pv);
  else if (action.kind === "repo.commit" || action.kind === "gitlab.merge_request") body = repoPreview(pv);
  else if (action.kind === "emulation.run") body = emulationPreview(ctx, pv);
  if (!body) return null;
  return ui.panel(t("actions.pv.title"), h("div", { class: "col", style: { gap: "12px" } }, ui.note(t("actions.pv.note"), "", "info"), body), null, { class: "act-preview" });
}

/** "Did the detection fire?" for an executed emulation tied to a detection candidate. */
function verifyBlock(ctx, action, base) {
  const p = action.params || {};
  if (action.kind !== "emulation.run" || action.status !== "executed" || !p.mission || !p.candidate) return null;
  const slot = h("div", { "aria-live": "polite" });
  const button = ui.gated(ctx, "analyst", ui.button(t("actions.verify"), { glyph: "check", dataset: { fkey: "verify-action" } }));
  button.addEventListener("click", async () => {
    if (button.disabled) return;
    button.disabled = true;
    clear(slot, ui.spinner(t("actions.verifying")));
    try {
      const r = await api.post(`${base}/actions/${action.id}/verify`);
      api.invalidate(base);
      clear(slot, h("div", { class: "col", style: { gap: "6px" } },
        h("div", { class: "row wrapping" }, ui.badge("emulation", r.verdict), h("span", { class: "mono" }, t("actions.verify_hits", { n: fmt.num(r.hits) }))),
        r.note ? h("div", { class: "muted wrap" }, r.note) : null,
        r.ledger_id ? h("a", { class: "mono", href: ctx.href("ledger", { row: r.ledger_id }) }, short(r.ledger_id)) : null));
    } catch (error) {
      clear(slot, ui.errorBox(error));
    } finally {
      if (ctx.can("analyst")) button.disabled = false;
    }
  });
  return ui.panel(t("actions.verify_title"), h("div", { class: "col", style: { gap: "8px" } }, h("p", { class: "muted", style: { margin: "0" } }, t("actions.verify_help")), h("div", { class: "row" }, button), slot));
}

// ---------------------------------------------------------------- result

function resultBlock(action) {
  const result = action.result;
  if (result === null || result === undefined) {
    return ui.note(action.status === "rejected" ? t("actions.no_result_rejected") : t("actions.no_result"), "", "info");
  }
  const parts = [];
  if (action.status === "failed" && isText(result.error)) {
    parts.push(ui.note([h("strong", {}, t("actions.error")), " ", h("span", { class: "mono" }, result.error)], "red", "cross"));
  }
  const texts = [["output", t("actions.result_output")], ["text", t("actions.result_text")]];
  for (const [key, label] of texts) {
    if (isText(result[key])) parts.push(h("div", {}, h("div", { class: "faint", style: { "margin-bottom": "4px" } }, label), ui.code(result[key], { label })));
  }
  parts.push(h("details", { class: "summary" }, h("summary", {}, t("actions.result_all")), ui.json(result)));
  return h("div", { class: "col" }, parts);
}

// ---------------------------------------------------------------- drawer

function drawerFor(ctx, action, titles, close) {
  const pending = action.status === "pending";
  const base = `/api/operations/${ctx.op.id}`;
  const allowed = list(ctx.op.scope && ctx.op.scope.allowed_actions);
  const refused = !allowed.includes(action.kind);
  const actor = (ctx.session && ctx.session.actor) || "";
  // four-eyes: the requester cannot approve their own request (rejecting it, i.e. withdrawing, stays)
  const own = Boolean(ctx.session && ctx.session.four_eyes) && String(action.requested_by || "").trim().toLowerCase() === actor.trim().toLowerCase();
  let busy = false;

  const decide = async (approve) => {
    if (busy) return;
    const body = approve
      ? h("div", { class: "col" },
        ui.note(t("actions.confirm_run", { actor }), "amber", "warning"),
        ui.kv(confirmRows(action)),
        h("div", { class: "faint" }, t("actions.confirm_audit", { actor })))
      : h("div", { class: "col" }, ui.kv(confirmRows(action).slice(0, 2)), h("div", { class: "muted" }, t("actions.confirm_reject_text", { actor })));
    const ok = await ui.confirm({
      title: approve ? t("actions.confirm_approve_title") : t("actions.confirm_reject_title"),
      body, confirmLabel: approve ? t("actions.approve") : t("actions.reject"), tone: approve ? "" : "danger",
    });
    if (!ok) return;
    busy = true;
    try {
      const row = await api.post(`${base}/actions/${action.id}/decision`, { approve });
      if (!approve) ctx.toast(t("actions.toast_rejected"));
      else if (row && row.status === "failed") ctx.toast(t("actions.toast_failed"), "error");
      else ctx.toast(t("actions.toast_approved"));
    } catch (error) {
      ctx.toast(ui.errorText(error), "error");
    } finally {
      busy = false;
      ctx.refresh(base);
    }
  };

  const params = paramRows(ctx, action.params);
  const body = [
    h("div", { class: "row wrapping" }, ui.badge("action", action.status), h("span", { class: "chip mono" }, action.kind), ui.classification(action.classification)),
    h("div", { class: "col", style: { gap: "2px" } }, h("strong", { class: "wrap" }, actionTitle(action.kind)),
      h("p", { class: "wrap muted", style: { margin: "0" }, lang: "en", title: t("actions.summary_english") }, action.summary)),
    refused ? ui.note(t("actions.scope_refuses", { kind: action.kind }), "amber", "warning") : null,
    pending ? ui.note(t("actions.pending_note"), "amber", "clock") : null,
    pending && own ? ui.note(t("err.self_approval"), "amber", "lock") : null,
    previewBlock(ctx, action),
    verifyBlock(ctx, action, base),
    ui.panel(pending ? t("actions.will_execute") : t("actions.was_executed"), [
      params.length ? ui.kv(params) : h("div", { class: "muted" }, t("actions.no_readable")),
      h("details", { class: "summary", open: pending, style: { "margin-top": "12px", "margin-bottom": "0" } }, h("summary", {}, t("actions.all_params")), ui.json(action.params === undefined ? {} : action.params)),
    ]),
    pending ? null : ui.panel(t("actions.result"), resultBlock(action)),
    ui.kv([
      [t("actions.requested_by"), h("span", { class: "row wrapping" }, ui.actor(action.requested_by), ui.time(action.requested_at, "dt"))],
      [t("actions.decided_by"), action.decided_by ? h("span", { class: "row wrapping" }, ui.actor(action.decided_by), ui.time(action.decided_at, "dt")) : h("span", { class: "faint" }, t("actions.not_decided"))],
      [t("actions.mission"), action.mission_id ? h("a", { href: ctx.hrefMission(action.mission_id) }, titles[action.mission_id] || short(action.mission_id)) : null],
      ["id", ui.ref(short(action.id), action.id)],
    ]),
  ];
  const buttons = pending ? [
    ui.gated(ctx, "lead", ui.button(t("actions.reject"), { glyph: "blocked", onclick: () => decide(false) })),
    own
      ? ui.button(t("actions.approve"), { kind: "primary", glyph: "checks", disabled: true, title: t("err.self_approval") })
      : ui.gated(ctx, "lead", ui.button(t("actions.approve"), { kind: "primary", glyph: "checks", onclick: () => decide(true) })),
  ] : null;
  return ui.drawer({ title: actionTitle(action.kind), kicker: [ui.badge("action", action.status), h("span", { class: "chip mono" }, action.kind)], classification: action.classification, onClose: close, body, actions: buttons });
}

// ---------------------------------------------------------------- screen

function emptyState() {
  return ui.empty(t("actions.empty_title"), t("actions.empty_text"), { icon: "actions", command: "ogar detection publish" });
}

export function view(ctx) {
  const q = ctx.q;
  const base = `/api/operations/${ctx.op.id}`;
  const close = () => ctx.setQuery({ a: null });

  const body = ui.loader(
    () => Promise.all([api.get(`${base}/actions`), api.get(`${base}/missions`)]),
    ([actions, missions]) => {
      const titles = Object.fromEntries(missions.map((m) => [m.id, m.title]));
      const selected = q.a ? actions.find((a) => a.id === q.a) : null;
      if (selected) ctx.drawer(drawerFor(ctx, selected, titles, close));
      else if (q.a) ctx.drawer(ui.drawer({ title: t("state.not_found"), onClose: close, body: ui.note(t("actions.not_found"), "amber", "warning") }));
      if (!actions.length) return emptyState();

      const counts = {};
      for (const a of actions) counts[a.status] = (counts[a.status] || 0) + 1;
      const statuses = STATUS_ORDER.filter((s) => counts[s]).concat(Object.keys(counts).filter((s) => !STATUS_ORDER.includes(s)));
      const status = q.status || "";
      const rows = ordered(actions).filter((a) => (!status || a.status === status) && matches(a, q.q, titles));

      const columns = [
        { label: t("actions.col.status"), cls: "fit", render: (a) => ui.badge("action", a.status), sort: (a) => STATUS_ORDER.indexOf(a.status) },
        { label: t("actions.col.kind"), cls: "fit", render: (a) => h("span", { class: "chip", title: a.kind }, actionTitle(a.kind)), sort: (a) => a.kind },
        { label: t("actions.col.summary"), render: (a) => h("span", { class: "clip", title: a.summary }, a.summary), sort: (a) => a.summary },
        { label: t("actions.col.mission"), cls: "fit opt cell-mission", render: (a) => (a.mission_id ? h("a", { class: "clip", href: ctx.hrefMission(a.mission_id), title: titles[a.mission_id] || "" }, titles[a.mission_id] || short(a.mission_id)) : h("span", { class: "faint" }, "–")), sort: (a) => titles[a.mission_id] || "" },
        { label: t("actions.col.requested"), cls: "fit", render: (a) => h("span", { class: "row" }, ui.actor(a.requested_by), ui.time(a.requested_at)), sort: (a) => a.requested_at },
        { label: t("actions.col.decided"), cls: "fit opt", render: (a) => (a.decided_by ? h("span", { class: "row" }, ui.actor(a.decided_by), ui.time(a.decided_at)) : h("span", { class: "faint" }, "–")), sort: (a) => a.decided_at },
      ];
      return [
        h("div", { class: "toolbar" },
          ui.search(q.q, (value) => ctx.setQuery({ q: value }), t("actions.filter")),
          ui.segmented([{ value: "", label: t("filter.all"), count: actions.length }, ...statuses.map((s) => ({ value: s, label: tk("action", s), count: counts[s] }))], status, (value) => ctx.setQuery({ status: value }), t("actions.col.status"))),
        ui.table(columns, rows, {
          key: (a) => a.id, selected: q.a, onOpen: (a) => ctx.setQuery({ a: a.id }), label: t("nav.actions"),
          empty: ui.empty(t("state.no_match"), null, { compact: true, icon: "filter" }),
        }),
        h("div", { class: "faint", style: { "margin-top": "8px" } }, tn("actions.shown", rows.length)),
      ];
    }, { lines: 8 });

  return [
    ui.viewHead({ title: t("nav.actions"), sub: t("actions.sub"), classification: ctx.op.classification }),
    ui.note(t("actions.gate_note"), "amber", "lock"),
    ctx.session && ctx.session.auth_mode === "none" ? ui.note(t("session.no_auth"), "red", "warning") : null,
    h("div", { style: { height: "12px" } }),
    body,
  ];
}
