// One incident across missions, and emulation traces: badges, grouping and the drawer blocks.
// Both come from the API at read time (finding.incident, finding.emulation_traces). The incident
// groups findings with the same technique family, host and artifact close in time; nothing is
// merged or hidden, every member stays listed. A trace is context ("looks like emulation
// tooling"), never a verdict.

import { h } from "./dom.js";
import { t, tk, tn } from "./i18n.js";
import { reviewBadge } from "./review.js";
import * as ui from "./ui.js";

const traces = (finding) => finding.emulation_traces || [];

/** Badge "looks like an emulation trace" (distinct from "OGAR emulation in window"). */
export function traceBadge(finding) {
  const found = traces(finding);
  if (!found.length) return null;
  const node = ui.tag(t("finding.trace_badge"), "amber", "warning");
  node.title = t("finding.trace_badge_title", { matches: found.map((x) => x.match).join(", ") });
  return node;
}

/** Badge on a finding that shares its incident with other findings. */
export function incidentBadge(finding) {
  const inc = finding.incident;
  if (!inc || inc.size < 2) return null;
  const node = ui.tag(t("incident.badge", { n: inc.size }), "blue", "finding");
  node.title = t("incident.same", { findings: tn("n.findings", inc.size), missions: tn("n.missions", inc.missions.length) });
  return node;
}

/** The incident's review for a member that has none of its own (display only, never copied). */
export function ratedInIncident(finding) {
  const review = finding.review ? null : finding.incident && finding.incident.review;
  if (!review) return null;
  const node = ui.tag(t("incident.rated", { verdict: tk("review", review.verdict), reviewer: review.reviewer }), "grey", "check");
  node.title = t("review.badge_title", { reviewer: review.reviewer, when: review.created_at, reason: review.reason });
  return node;
}

/** Findings in incident order: [{key, incident, items}], first appearance decides the order.
 *  A finding without an incident (no technique) is a group of its own. */
export function groupFindings(findings) {
  const groups = [];
  const index = new Map();
  for (const f of findings) {
    const key = f.incident ? f.incident.id : `single:${f.id}`;
    if (!index.has(key)) {
      const group = { key, incident: f.incident || null, items: [] };
      index.set(key, group);
      groups.push(group);
    }
    index.get(key).items.push(f);
  }
  return groups;
}

export const SEVERITIES = ["critical", "high", "medium", "low", "info"];

export function topSeverity(items) {
  return SEVERITIES.find((s) => items.some((f) => f.props.severity === s)) || "info";
}

/** Drawer block of a finding that belongs to an incident seen elsewhere. */
export function incidentBlock(ctx, finding) {
  const inc = finding.incident;
  if (!inc || inc.size < 2) return null;
  const links = inc.missions.map((m) => (m.operation === ctx.op.name
    ? h("a", { href: ctx.hrefMission(m.id), title: m.title }, m.title || m.id.slice(0, 8))
    : h("span", { title: m.operation }, `${m.title || m.id.slice(0, 8)} (${m.operation})`)));
  const rated = ratedInIncident(finding);
  return ui.note([
    h("strong", {}, t("incident.same", { findings: tn("n.findings", inc.size), missions: tn("n.missions", inc.missions.length) })), " ", t("incident.note"),
    h("div", { class: "row wrapping", style: { "margin-top": "4px" } }, links),
    inc.time_unknown ? h("div", { class: "faint" }, t("incident.time_unknown")) : null,
    rated ? h("div", { class: "row wrapping", style: { "margin-top": "4px" } }, rated, h("span", { class: "faint" }, t("incident.rated_note"))) : null,
  ], "blue", "finding");
}

/** Drawer block listing the traces and where they matched. */
export function traceBlock(ctx, finding) {
  const found = traces(finding);
  if (!found.length) return null;
  return ui.note([
    h("strong", {}, t("finding.trace_title")), " ", t("finding.trace_note"),
    h("ul", { class: "list", style: { "margin-top": "6px" } }, found.map((x) => h("li", {}, h("div", { class: "row wrapping" },
      h("span", { class: "chip mono" }, x.match), h("span", { class: "faint" }, tk("finding.trace_kind", x.kind)),
      x.technique_id ? ui.technique(x.technique_id, ctx.op.name) : null)))),
  ], "amber", "warning");
}

/** A group of an operation-level list: summary line, members underneath (all listed). */
export function incidentGroup(ctx, group, titles) {
  const items = group.items;
  const inc = group.incident;
  const head = items[0];
  const open = (f) => ctx.hrefMission(f.mission_id, { n: f.ref });
  const member = (f) => h("li", {},
    ui.severity(f.props.severity),
    h("a", { class: "grow wrap", href: open(f), title: f.props.title }, f.props.title),
    traceBadge(f),
    f.mission_id ? h("a", { class: "muted clip", style: { "max-width": "200px" }, href: ctx.hrefMission(f.mission_id) }, titles[f.mission_id] || f.mission_id.slice(0, 8)) : null,
    ui.time(f.created_at),
    reviewBadge(f.review) || ratedInIncident(f));
  if (!inc || (items.length === 1 && inc.size < 2)) {
    return h("li", { class: "incident single" }, h("ul", { class: "list" }, member(head)));
  }
  const review = inc.review ? ui.tag(t("incident.rated", { verdict: tk("review", inc.review.verdict), reviewer: inc.review.reviewer }), "grey", "check") : ui.tag(t("findings.not_reviewed"), "grey", "dots");
  const outside = inc.size - items.length;
  const traced = [...new Set(items.flatMap((f) => traces(f).map((x) => x.match)))];
  return h("li", { class: "incident" }, h("details", { open: items.length < 4 },
    h("summary", { class: "row wrapping" },
      ui.severity(inc.severity),
      h("strong", { class: "wrap" }, head.props.title),
      ui.tag(t("incident.size", { findings: tn("n.findings", items.length), missions: tn("n.missions", new Set(items.map((f) => f.mission_id)).size) }), "blue", "finding"),
      traced.length ? ui.tag(t("finding.trace_badge"), "amber", "warning") : null,
      review),
    h("div", { class: "faint", style: { margin: "4px 0" } },
      outside > 0 ? t("incident.outside", { n: outside }) : null,
      inc.time_unknown ? ` ${t("incident.time_unknown")}` : null),
    h("ul", { class: "list" }, items.map(member))));
}
