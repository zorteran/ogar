// Threat intelligence: the operation's threat focus, CTI reports and IOCs with their lifecycle
// and sightings. Reports and IOCs belong to the instance (threat graph); the focus to the operation.

import * as api from "../api.js";
import { h, icon } from "../dom.js";
import { focusButton } from "../focus.js";
import { fmt, t, tk, tn } from "../i18n.js";
import { sweepDialog } from "../jobs.js";
import * as ui from "../ui.js";

const IOC_STATUSES = ["active", "expired", "false_positive"];
const IOC_LIMIT = 500;

const sightings = (node) => node.props.sightings || 0;

function focusPanel(ctx, focus, reports) {
  if (!focus) {
    return ui.panel(t("intel.focus"), ui.empty(t("intel.focus_empty"), t("intel.focus_empty_detail"), { icon: "intel", compact: true, action: focusButton(ctx, reports, { kind: "primary" }) }));
  }
  const p = focus.props;
  const titles = Object.fromEntries(reports.map((r) => [r.props.sha256, r.props.title]));
  const group = (label, items, empty) => h("div", {}, h("h3", { class: "title", style: { "margin-bottom": "6px" } }, label),
    items.length ? h("div", { class: "row wrapping" }, items) : h("div", { class: "muted" }, empty));
  return ui.panel(t("intel.focus"), h("div", { class: "col", style: { gap: "12px" } },
    group(t("intel.actors"), (p.actor_ids || []).map((id) => h("span", { class: "chip mono" }, icon("user"), id)), t("intel.no_actors")),
    group(t("intel.techniques"), (p.technique_ids || []).map((id) => ui.technique(id, ctx.op.name)), t("intel.no_techniques")),
    group(t("intel.focus_reports"), (p.report_ids || []).map((sha) => h("span", { class: "chip", title: sha }, icon("reports"), titles[sha] || sha.slice(0, 12))), t("intel.no_reports_in_focus")),
    h("div", { class: "row wrapping faint" }, ui.actor(focus.created_by), ui.time(focus.created_at), t("intel.focus_set"))),
  h("span", { class: "row" }, focusButton(ctx, reports, { class: "small" }), h("a", { href: ctx.href("coverage") }, t("nav.coverage"))), { class: "intel-focus" });
}

function reportsPanel(ctx, focus, reports) {
  const inFocus = new Set((focus && focus.props.report_ids) || []);
  const columns = [
    { label: t("intel.col.title"), sort: (n) => n.props.title.toLowerCase(), render: (n) => h("span", { class: "row" }, h("span", { class: "clip", title: n.props.title }, n.props.title), inFocus.has(n.props.sha256) ? ui.tag(t("intel.in_focus"), "accent", "diamond") : null) },
    { label: t("intel.col.source"), cls: "fit", sort: (n) => n.props.source || "", render: (n) => (n.props.source ? n.props.source : h("span", { class: "faint" }, "–")) },
    { label: t("intel.col.media"), cls: "fit", render: (n) => h("span", { class: "chip mono" }, n.props.media_type || "–") },
    { label: t("intel.col.techniques"), sort: (n) => (n.props.technique_ids || []).length, render: (n) => {
      const ids = n.props.technique_ids || [];
      return h("span", { class: "row wrapping" }, h("span", { class: "mono" }, fmt.num(ids.length)), ids.slice(0, 3).map((id) => ui.technique(id, ctx.op.name)), ids.length > 3 ? h("span", { class: "faint" }, `+${ids.length - 3}`) : null);
    } },
    { label: t("intel.col.actors"), cls: "fit", render: (n) => ((n.props.actor_ids || []).length ? h("span", { class: "row wrapping" }, n.props.actor_ids.map((id) => h("span", { class: "chip mono" }, id))) : h("span", { class: "faint" }, "–")) },
    { label: t("intel.col.iocs"), cls: "fit num", sort: (n) => n.props.ioc_count || 0, render: (n) => fmt.num(n.props.ioc_count || 0) },
    { label: t("intel.col.added"), cls: "fit", sort: (n) => n.created_at, render: (n) => h("span", { class: "row" }, ui.actor(n.created_by), ui.time(n.created_at)) },
    ...(ui.classificationMarks() ? [{ label: t("intel.col.class"), cls: "fit", render: (n) => ui.classification(n.classification) }] : []),
  ];
  return ui.panel(t("intel.reports"), ui.table(columns, reports, {
    key: (n) => n.id, label: t("intel.reports"),
    empty: ui.empty(t("intel.reports_empty"), t("intel.reports_empty_detail"), { icon: "reports", compact: true, command: `ogar cti extract <plik> -o ${ctx.op.name}` }),
  }), h("span", { class: "faint" }, tn("intel.n_reports", reports.length)));
}

function iocPanel(ctx, iocs, total) {
  const q = ctx.q;
  const status = IOC_STATUSES.includes(q.status) ? q.status : "";
  const types = [...new Set(iocs.map((n) => n.props.ioc_type))].sort();
  const counts = Object.fromEntries(IOC_STATUSES.map((s) => [s, iocs.filter((n) => n.props.status === s).length]));
  const needle = (q.q || "").toLowerCase();
  const rows = iocs
    .filter((n) => (!status || n.props.status === status) && (!q.type || n.props.ioc_type === q.type) && (!q.hits || sightings(n) > 0)
      && (!needle || String(n.props.value).toLowerCase().includes(needle)))
    .sort((a, b) => sightings(b) - sightings(a));
  const shown = rows.slice(0, IOC_LIMIT);
  const none = (value) => (value ? ui.time(value) : h("span", { class: "faint" }, "–"));
  const columns = [
    { label: t("intel.col.type"), cls: "fit", sort: (n) => n.props.ioc_type, render: (n) => h("span", { class: "chip mono" }, n.props.ioc_type) },
    { label: t("intel.col.value"), sort: (n) => String(n.props.value), render: (n) => h("span", { class: "clip mono", title: String(n.props.value) }, ui.ref(String(n.props.value).length > 80 ? `${String(n.props.value).slice(0, 80)}…` : String(n.props.value), String(n.props.value))) },
    { label: t("intel.col.status"), cls: "fit", sort: (n) => n.props.status, render: (n) => ui.badge("ioc", n.props.status) },
    { label: t("intel.col.sightings"), cls: "fit num", title: t("intel.sightings_help"), sort: sightings, render: (n) => (sightings(n) > 0
      ? h("span", { class: "row fg-red", style: { "justify-content": "flex-end", "font-weight": "700" }, title: t("intel.sightings_help") }, icon("diamond"), fmt.num(sightings(n)))
      // null = never swept in this environment: that is not "0 hits"
      : n.props.last_swept_at === null ? h("span", { class: "fg-violet", title: t("intel.not_swept_help") }, t("intel.not_swept"))
        : h("span", { class: "faint", title: n.props.last_swept_at ? t("intel.swept_at", { when: fmt.dt(n.props.last_swept_at) }) : null }, "0")) },
    { label: t("intel.col.last_sighting"), cls: "fit", sort: (n) => n.props.last_sighting || "", render: (n) => none(n.props.last_sighting) },
    { label: t("intel.col.first_reported"), cls: "fit", sort: (n) => n.props.first_reported || "", render: (n) => none(n.props.first_reported) },
    { label: t("intel.col.expires"), cls: "fit", sort: (n) => n.props.expires || "", render: (n) => none(n.props.expires) },
  ];
  const toolbar = h("div", { class: "toolbar" },
    ui.search(q.q, (value) => ctx.setQuery({ q: value || null }), t("intel.filter")),
    types.length > 1 ? ui.select([{ value: "", label: t("intel.any_type") }, ...types.map((x) => ({ value: x, label: x }))], q.type || "", (value) => ctx.setQuery({ type: value || null }), { "aria-label": t("intel.col.type") }) : null,
    ui.segmented([{ value: "", label: t("filter.all"), count: iocs.length }, ...IOC_STATUSES.map((s) => ({ value: s, label: tk("ioc", s), count: counts[s] }))],
      status, (value) => ctx.setQuery({ status: value || null }), t("intel.col.status")),
    h("button", { class: "btn", type: "button", "aria-pressed": String(Boolean(q.hits)), onclick: () => ctx.setQuery({ hits: q.hits ? null : 1 }) }, icon("diamond"), t("intel.only_sightings"), ui.count(iocs.filter((n) => sightings(n) > 0).length)));
  return ui.panel(t("intel.iocs"), [
    toolbar,
    total > iocs.length ? h("div", { style: { "margin-bottom": "8px" } }, ui.note(t("intel.truncated", { shown: fmt.num(iocs.length), total: fmt.num(total) }), "amber", "warning")) : null,
    iocs.length && !rows.length ? ui.empty(t("state.no_match"), null, { compact: true, icon: "filter" })
      : ui.table(columns, shown, { key: (n) => n.id, label: t("intel.iocs"), empty: ui.empty(t("intel.iocs_empty"), t("intel.iocs_empty_detail"), { icon: "intel", compact: true, command: `ogar cti extract <plik> -o ${ctx.op.name}` }) }),
    rows.length > IOC_LIMIT ? h("div", { class: "faint", style: { "margin-top": "8px" } }, t("intel.cap", { n: IOC_LIMIT, total: fmt.num(rows.length) })) : null,
    h("div", { class: "faint", style: { "margin-top": "8px" } }, t("intel.ioc_note")),
  ], h("span", { class: "faint" }, tn("intel.n_iocs", total)));
}

export function view(ctx) {
  const body = ui.loader(() => api.get(`/api/operations/${ctx.op.id}/intel`, 30), (data) => h("div", { class: "grid" },
    h("div", { class: "span-12" }, ui.note([t("intel.scope_note"), " ", t("intel.sweep_note")], "", "info")),
    h("div", { class: "span-12" }, focusPanel(ctx, data.focus, data.reports)),
    h("div", { class: "span-12" }, reportsPanel(ctx, data.focus, data.reports)),
    h("div", { class: "span-12" }, iocPanel(ctx, data.iocs, data.ioc_total))), { lines: 10 });
  const sweep = ui.gated(ctx, "analyst", ui.button(t("intel.sweep_run"), { kind: "primary", glyph: "play", onclick: () => sweepDialog(ctx) }));
  return [ui.viewHead({ title: t("nav.intel"), sub: t("intel.sub"), classification: ctx.op.classification, actions: sweep }), body];
}
