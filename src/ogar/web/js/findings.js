// Findings-to-review queue (Missions screen, "Findings" tab): the findings of every mission of
// the operation with their latest analyst review. A row opens the finding in its mission, where
// the review panel and dialog of review.js work; nothing here reviews anything itself.

import { h, icon } from "./dom.js";
import { t, tk } from "./i18n.js";
import { groupFindings, incidentBadge, incidentGroup, ratedInIncident, traceBadge } from "./incidents.js";
import { reviewBadge, VERDICTS } from "./review.js";
import * as ui from "./ui.js";

export const FINDINGS_LIMIT = 1000; // the API maximum: more would be silently cut, so say so

const FILTERS = ["none", ...VERDICTS, "any"];

export const unreviewed = (findings) => findings.filter((f) => !f.review).length;

const verdictOf = (f) => (f.review ? f.review.verdict : null);

/** findings: rows of GET /findings?review=any; missions: [{id, title}]. */
export function findingsQueue(ctx, findings, missions) {
  const titles = Object.fromEntries(missions.map((m) => [m.id, m.title]));
  const filter = FILTERS.includes(ctx.q.review) ? ctx.q.review : "none";
  const needle = (ctx.q.q || "").toLowerCase();
  const counts = { none: unreviewed(findings), any: findings.length };
  for (const verdict of VERDICTS) counts[verdict] = findings.filter((f) => verdictOf(f) === verdict).length;
  const inFilter = (f) => (filter === "any" ? true : filter === "none" ? !f.review : verdictOf(f) === filter);
  const rows = findings.filter((f) => inFilter(f) && (!needle || `${f.props.title} ${titles[f.mission_id] || ""} ${f.ref}`.toLowerCase().includes(needle)));
  const label = (value) => (value === "none" ? t("findings.filter_none") : value === "any" ? t("filter.all") : tk("review", value));
  const open = (f) => ctx.go(["o", ctx.op.name, "m", f.mission_id], { n: f.ref });
  const columns = [
    { label: t("findings.col.severity"), cls: "fit", sort: (f) => ui.SEVERITY_ORDER.indexOf(f.props.severity), render: (f) => ui.severity(f.props.severity) },
    { label: t("findings.col.title"), sort: (f) => f.props.title.toLowerCase(), render: (f) => h("span", { class: "row" }, h("a", { class: "clip", href: ctx.hrefMission(f.mission_id, { n: f.ref }), title: f.props.title }, f.props.title), incidentBadge(f), traceBadge(f)) },
    { label: t("findings.col.mission"), cls: "fit opt cell-mission", sort: (f) => (titles[f.mission_id] || "").toLowerCase(), render: (f) => (f.mission_id ? h("a", { class: "clip muted", style: { "max-width": "240px" }, href: ctx.hrefMission(f.mission_id), title: titles[f.mission_id] || "" }, titles[f.mission_id] || f.mission_id.slice(0, 8)) : h("span", { class: "faint" }, "–")) },
    { label: t("findings.col.time"), cls: "fit", sort: (f) => f.created_at, render: (f) => ui.time(f.created_at) },
    { label: t("findings.col.review"), cls: "fit", sort: (f) => verdictOf(f) || "", render: (f) => reviewBadge(f.review) || ratedInIncident(f) || ui.tag(t("findings.not_reviewed"), "grey", "dots") },
  ];
  // incidents: one event found by several missions is one row; ON by default on this list
  const grouped = ctx.q.group !== "0";
  const groupToggle = ui.check(t("findings.group"), { checked: grouped, title: t("findings.group_title"), onchange: (event) => ctx.setQuery({ group: event.target.checked ? null : "0" }) });
  const table = ui.table(columns, rows, {
    key: (f) => f.id, onOpen: open, label: t("findings.tab"),
    empty: findings.length
      ? ui.empty(filter === "none" ? t("findings.all_reviewed") : t("state.no_match"), filter === "none" ? t("findings.all_reviewed_detail") : null, { compact: true, icon: filter === "none" ? "check" : "filter" })
      : ui.empty(t("findings.empty"), t("findings.empty_detail"), { compact: true, icon: "finding" }),
  });
  // a group is shown whole when any of its members passes the filter: the incident is one event
  const visible = new Set(rows.map((f) => f.id));
  const groups = groupFindings(findings).filter((g) => g.items.some((f) => visible.has(f.id)));
  const body = grouped && rows.length ? h("ul", { class: "incidents list", "aria-label": t("incident.list") }, groups.map((g) => incidentGroup(ctx, g, titles))) : table;
  return [
    h("div", { class: "toolbar" },
      ui.search(ctx.q.q, (value) => ctx.setQuery({ q: value || null }), t("findings.filter")),
      groupToggle,
      ui.segmented(FILTERS.map((value) => ({ value, label: label(value), count: counts[value] })), filter, (value) => ctx.setQuery({ review: value === "none" ? null : value }), t("findings.review_filter"))),
    findings.length >= FINDINGS_LIMIT ? h("div", { style: { "margin-bottom": "8px" } }, ui.note(t("findings.truncated", { n: FINDINGS_LIMIT }), "amber", "warning")) : null,
    body,
    h("div", { class: "faint", style: { "margin-top": "8px" } }, icon("info"), " ", t("findings.note")),
  ];
}
