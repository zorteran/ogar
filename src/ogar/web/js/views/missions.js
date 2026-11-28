// Missions of an operation, with what each one found and what it could not see.

import * as api from "../api.js";
import { h, icon } from "../dom.js";
import { FINDINGS_LIMIT, findingsQueue, unreviewed } from "../findings.js";
import { fmt, t, tk } from "../i18n.js";
import * as ui from "../ui.js";

const sum = (bucket) => Object.values(bucket || {}).reduce((a, b) => a + b, 0);

function verdicts(counts) {
  const parts = ui.VERDICT_ORDER.filter((v) => counts && counts[v]).map((v) => ui.badge("verdict", v, String(counts[v])));
  for (const node of parts) node.title = tk("verdict", node.dataset.value);
  return parts.length ? h("span", { class: "row" }, parts) : h("span", { class: "faint" }, "–");
}

function topSeverity(counts) {
  const top = ui.SEVERITY_ORDER.find((s) => counts && counts[s]);
  if (!top) return h("span", { class: "faint" }, "–");
  return h("span", { class: "row" }, ui.severity(top), h("span", { class: "mono muted" }, `×${sum(counts)}`));
}

export function newMission(ctx) {
  const text = h("textarea", { class: "textarea", rows: "6", required: true, minlength: "5", maxlength: "20000", autofocus: true, placeholder: t("missions.new_placeholder"), style: { width: "100%" } });
  const title = h("input", { class: "input", maxlength: "300", style: { width: "100%" } });
  const error = h("div", {});

  // time window: the whole operation window (default), the last N hours, or a range inside it
  const scope = ctx.op.scope || {};
  let mode = "whole";
  const hoursInput = h("input", { class: "input mono", type: "number", min: "1", max: "8760", step: "1", value: "24", style: { width: "88px" }, "aria-label": t("missions.window_hours"), disabled: true });
  const from = h("input", { class: "input", type: "datetime-local", "aria-label": `${t("wiz.from")} (${fmt.zone()})`, disabled: true });
  const to = h("input", { class: "input", type: "datetime-local", "aria-label": `${t("wiz.to")} (${fmt.zone()})`, disabled: true });
  const sync = () => { hoursInput.disabled = mode !== "hours"; from.disabled = mode !== "range"; to.disabled = mode !== "range"; };
  const radioName = `mission-window-${Math.random().toString(36).slice(2, 8)}`;
  const radio = (value, label, content) => ui.check(content, { type: "radio", name: radioName, ariaLabel: label, checked: mode === value, onchange: () => { mode = value; sync(); } });
  const windowBox = h("div", { class: "col", style: { gap: "6px" }, role: "radiogroup", "aria-label": t("missions.window") },
    radio("whole", t("missions.window_whole"), h("span", {}, t("missions.window_whole"), scope.time_from ? h("span", { class: "faint mono" }, ` (${fmt.window(scope.time_from, scope.time_to)})`) : null)),
    radio("hours", t("missions.window_last"), h("span", { class: "row wrapping", style: { gap: "6px" } }, t("missions.window_last"), hoursInput, t("missions.window_hours_unit"))),
    radio("range", t("missions.window_range"), t("missions.window_range")),
    h("div", { class: "row wrapping", style: { "margin-left": "20px" } }, from, h("span", { "aria-hidden": "true" }, "→"), to, h("span", { class: "chip mono", title: t("wiz.zone_help") }, icon("clock"), fmt.zone())));

  const windowBody = () => {
    if (mode === "hours") {
      const n = Number(hoursInput.value);
      if (!Number.isInteger(n) || n < 1 || n > 8760) throw new Error(t("missions.err_hours"));
      return { last_hours: n };
    }
    if (mode === "range") {
      const start = fmt.fromInput(from.value);
      const end = fmt.fromInput(to.value);
      if (!start || !end) throw new Error(t("wiz.err_window_whole"));
      if (!(end > start)) throw new Error(t("wiz.err_window_order"));
      return { window_from: start.toISOString(), window_to: end.toISOString() };
    }
    return {};
  };

  const submit = async () => {
    if (text.value.trim().length < 5) { text.focus(); return; }
    error.replaceChildren();
    let narrowed;
    try {
      narrowed = windowBody();
    } catch (err) {
      error.replaceChildren(ui.note(err.message, "amber", "warning"));
      return;
    }
    try {
      const created = await api.post(`/api/operations/${ctx.op.id}/missions`, { input_text: text.value.trim(), title: title.value.trim() || null, ...narrowed });
      ui.closeDialog();
      api.invalidate(`/api/operations/${ctx.op.id}`);
      ctx.go(["o", ctx.op.name, "m", created.id]);
    } catch (err) {
      error.replaceChildren(ui.errorBox(err)); // a window outside the operation's is a 422: its detail says so
    }
  };
  ui.dialog({
    title: t("missions.new"), wide: true,
    body: [
      ui.note(t("missions.new_note", { op: ctx.op.name }), "", "info"),
      ui.field(t("missions.new_input"), text, t("missions.new_help")),
      ui.field(t("missions.new_title"), title),
      h("div", { class: "field" }, h("span", { class: "label" }, t("missions.window")), windowBox, h("span", { class: "help" }, t("missions.window_help"))),
      error,
    ],
    actions: [ui.button(t("action.cancel"), { onclick: ui.closeDialog }), ui.button(t("missions.start"), { kind: "primary", glyph: "play", onclick: submit })],
  });
}

export function view(ctx) {
  const status = ctx.q.status || "";
  const needle = (ctx.q.q || "").toLowerCase();
  const head = ui.viewHead({
    title: t("nav.missions"), sub: ctx.op.name, classification: ctx.op.classification,
    actions: ui.gated(ctx, "analyst", ui.button(t("missions.new"), { kind: "primary", glyph: "plus", onclick: () => newMission(ctx) })),
  });
  const tab = ctx.q.tab === "findings" ? "findings" : "missions";
  const body = ui.loader(
    () => Promise.all([
      api.get(`/api/operations/${ctx.op.id}/missions`), api.get(`/api/operations/${ctx.op.id}/summary`),
      api.get(`/api/operations/${ctx.op.id}/findings?review=any&limit=${FINDINGS_LIMIT}`).catch(() => null),
    ]),
    ([missions, summary, findings]) => {
      const tabBar = ui.tabs([
        { id: "missions", label: t("nav.missions"), icon: "missions", count: missions.length },
        { id: "findings", label: t("findings.tab"), icon: "finding", count: findings ? unreviewed(findings) : null, alert: true },
      ], tab, (next) => ctx.setQuery({ tab: next === "missions" ? null : next, status: null, review: null, q: null }, false), t("missions.views"));
      if (tab === "findings") {
        return [tabBar, h("div", { role: "tabpanel", "aria-label": t("findings.tab") }, findings
          ? findingsQueue(ctx, findings, missions)
          : ui.note(t("findings.unavailable"), "amber", "warning"))];
      }
      const byStatus = {};
      for (const m of missions) byStatus[ui.missionState(m)] = (byStatus[ui.missionState(m)] || 0) + 1;
      const rows = missions.filter((m) => (!status || ui.missionState(m) === status) &&(!needle || `${m.title} ${m.input_kind} ${m.created_by}`.toLowerCase().includes(needle)));
      const per = (m) => summary.per_mission[m.id] || {};
      const toolbar = h("div", { class: "toolbar" },
        ui.search(ctx.q.q, (q) => ctx.setQuery({ q }), t("missions.filter")),
        ui.segmented([{ value: "", label: t("filter.all"), count: missions.length }, ...["open", "queued", "running", "closed", "failed", "interrupted"].filter((s) => byStatus[s]).map((s) => ({ value: s, label: tk("mission", s), count: byStatus[s] }))], status, (value) => ctx.setQuery({ status: value }), t("missions.status")));
      if (!missions.length) {
        return ui.empty(t("missions.empty"), t("missions.empty_detail"), { icon: "missions", command: `ogar mission run -o ${ctx.op.name} "…"`, action: ui.gated(ctx, "analyst", ui.button(t("missions.new"), { kind: "primary", glyph: "plus", onclick: () => newMission(ctx) })) });
      }
      return [tabBar, h("div", { role: "tabpanel", "aria-label": t("nav.missions") }, toolbar, ui.table([
        { label: t("missions.col.status"), cls: "fit", render: (m) => ui.missionBadge(m), sort: (m) => ui.missionState(m) },
        { label: t("missions.col.title"), render: (m) => h("a", { class: "clip", href: ctx.hrefMission(m.id), title: m.title }, m.title), sort: (m) => m.title.toLowerCase() },
        { label: t("missions.col.kind"), cls: "opt fit", render: (m) => h("span", { class: "row" }, h("span", { class: "chip" }, tk("input", m.input_kind)), m.parent_mission_id ? h("span", { class: "chip", title: t("missions.rerun") }, icon("refresh")) : null), sort: (m) => m.input_kind },
        { label: t("missions.col.verdicts"), cls: "fit", render: (m) => verdicts(per(m).hypotheses) },
        { label: t("missions.col.findings"), cls: "fit", render: (m) => topSeverity(per(m).findings), sort: (m) => sum(per(m).findings) },
        { label: t("missions.col.gaps"), cls: "fit", render: (m) => (sum(per(m).gaps) ? h("span", { class: "badge tone-violet" }, icon("eyeoff"), String(sum(per(m).gaps))) : h("span", { class: "faint" }, "–")), sort: (m) => sum(per(m).gaps) },
        { label: t("missions.col.leads"), cls: "opt fit num", render: (m) => ((per(m).leads || {}).open ? fmt.num(per(m).leads.open) : h("span", { class: "faint" }, "–")), sort: (m) => (per(m).leads || {}).open || 0 },
        { label: t("missions.col.created"), cls: "fit", render: (m) => ui.time(m.created_at), sort: (m) => m.created_at },
        { label: t("missions.col.by"), cls: "opt fit", render: (m) => ui.actor(m.created_by), sort: (m) => m.created_by },
      ], rows, { key: (m) => m.id, onOpen: (m) => ctx.go(["o", ctx.op.name, "m", m.id]), label: t("nav.missions"), empty: ui.empty(t("state.no_match"), null, { compact: true }) }))];
    }, { lines: 8 });
  return [head, body];
}
