// Alerts: the standing alert-triage queue (ADR-022, ADR-026). Groups (one signature on one host)
// are read from the SIEM and merged into INCIDENTS (groups of one host starting close together):
// the queue spends one model run per incident, and only on those the deterministic first sieve
// did not set aside. OGAR never changes an alert in the SIEM: a verdict exists only here. Reading
// and triage run as jobs (jobs.js); the list reloads when a job finishes.

import * as api from "../api.js";
import { h, icon } from "../dom.js";
import {
  ALERTS_LIMIT, QUEUE_KINDS, SEGMENTS, VERDICTS, dispositionChip, inQueue, kindLabel, reasonText, scoreMark, severityRank, stateTag, verdictBadge, verdictLine,
} from "../alerts.js";
import { fmt, t, tk } from "../i18n.js";
import * as jobs from "../jobs.js";
import * as ui from "../ui.js";

const short = (id) => String(id || "").replace(/-/g, "").slice(0, 8);
const KINDS = ["queue", "log_rule", "all"]; // value of the kind filter: default, only log rules, everything
const expanded = new Set(); // incident ids the analyst opened (kept while the screen is reloaded)

/** Start a job; the shell toasts the outcome and the jobs chip follows it. Refusals are toasted already. */
function run(ctx, body, button) {
  if (button) button.disabled = true;
  jobs.startJob(ctx, body).catch(() => {}).finally(() => { if (button) button.disabled = false; });
}

/** How many incident missions the queue's budget allows right now (null while unknown). */
function budgetLeft(counts) {
  if (!counts) return null;
  const { max_per_run: perRun, max_per_day: perDay, day_used: used } = counts.budget;
  return Math.max(0, Math.min(perRun, perDay - used, counts.incidents.to_triage));
}

async function triageNext(ctx, button) {
  const counts = await api.get(`/api/operations/${ctx.op.id}/alerts/counts`, 0).catch(() => null);
  const left = budgetLeft(counts);
  const confirmed = await ui.confirm({
    title: t("alerts.triage_title"),
    body: [
      counts ? ui.note(t("alerts.triage_budget", { n: fmt.num(left), todo: fmt.num(counts.incidents.to_triage), used: fmt.num(counts.budget.day_used), max: fmt.num(counts.budget.max_per_day) }), left ? "" : "amber", "clock") : null,
      ui.note(t("alerts.triage_note", { actor: ctx.session.actor }), "", "info"),
    ],
    confirmLabel: t("alerts.triage_start"),
  });
  if (confirmed) run(ctx, { kind: "alert_triage" }, button);
}

/** By hand, whatever the first sieve said: one group, or the whole incident (one mission). */
async function triageByHand(ctx, { group = null, incident = null, name, button = null }) {
  const confirmed = await ui.confirm({
    title: incident ? t("alerts.triage_incident_title") : t("alerts.triage_group_title"),
    body: [
      h("strong", { class: "wrap" }, name),
      ui.note(incident ? t("alerts.triage_incident_note", { actor: ctx.session.actor }) : t("alerts.triage_group_note", { actor: ctx.session.actor }), "", "info"),
    ],
    confirmLabel: t("alerts.triage_start"),
  });
  if (confirmed) run(ctx, incident ? { kind: "alert_triage", incident } : { kind: "alert_triage", group }, button);
}

// ---------------------------------------------------------------- drawer

/** "Verdict from operation X": the verdict was triaged in another operation of the environment. */
function inheritedChip(g) {
  const from = g.inherited_from;
  if (!from) return null;
  const node = ui.tag(t("alerts.inherited_chip", { op: from.operation }), "blue", "arrowright");
  node.title = t("alerts.inherited_title", { op: from.operation, mission: short(from.mission_id), when: fmt.dt(from.triaged_at) });
  node.style.setProperty("max-width", "26ch");
  node.style.setProperty("overflow", "hidden");
  node.style.setProperty("text-overflow", "ellipsis");
  node.style.setProperty("flex-shrink", "1");
  return node;
}

/** The first sieve of a group: disposition, score, and WHY (every reason as a line). */
function sievePanel(g) {
  const pre = g.pretriage;
  if (!pre) return null;
  return ui.panel(t("alerts.sieve_title"), [
    h("div", { class: "row wrapping" }, dispositionChip(pre), h("span", { class: "faint" }, t("alerts.score")), scoreMark(pre.score),
      g.hours_active !== null && g.hours_active !== undefined ? h("span", { class: "faint" }, t("alerts.hours_active", { n: fmt.num(g.hours_active) })) : null),
    h("ul", { class: "list" }, pre.reasons.map((r) => h("li", {}, h("div", { class: "grow wrap" }, reasonText(r))))),
    h("p", { class: "faint", style: { margin: "6px 0 0" } }, t("alerts.sieve_help")),
  ]);
}

/** The other groups of the same incident (the group's neighbours in time on this host). */
function incidentPanel(ctx, g, members) {
  const others = (members || []).filter((m) => m.ref !== g.ref);
  if (!others.length) return null;
  return ui.panel(t("alerts.incident_title", { n: others.length + 1 }), [
    h("p", { class: "faint", style: { margin: "0 0 6px" } }, t("alerts.incident_help")),
    h("ul", { class: "list" }, others.map((r) => h("li", {}, ui.severity(r.severity),
      h("div", { class: "grow wrap" }, h("a", { href: ctx.hrefWith({ g: r.ref }) }, r.signature), h("span", { class: "faint mono" }, ` ${r.ref}`)),
      stateTag(r.state), verdictBadge(r.verdict)))),
  ]);
}

function drawerFor(ctx, g, members, close) {
  const missionLink = g.mission ? ui.linkButton(t("alerts.open_mission"), ctx.hrefMission(g.mission.id), { glyph: "missions" }) : null;
  const sieved = g.state === "new" && g.pretriage && g.pretriage.disposition !== "to_triage";
  const body = [
    h("div", { class: "row wrapping" }, ui.severity(g.severity), stateTag(g.state), verdictLine(g), h("span", { class: "chip" }, kindLabel(g.kind)), ui.classification(g.classification)),
    g.kind === "log_rule" ? ui.note(t("alerts.log_rule_hint"), "violet", "eyeoff") : null,
    g.state === "failed" ? ui.note([h("strong", {}, t("alerts.failed")), h("div", { class: "prose mono wrap", style: { "margin-top": "4px" } }, g.error || "–")], "red", "cross") : null,
    g.verdict === "explained" ? ui.note(t("alerts.explained_note"), "blue", "check") : null,
    g.verdict === "true_positive" ? ui.note(t("alerts.confirmed_note"), "", "info") : null,
    g.inherited_from ? ui.note(t("alerts.inherited_note", { op: g.inherited_from.operation, mission: short(g.inherited_from.mission_id), when: fmt.dt(g.inherited_from.triaged_at) }), "blue", "arrowright") : null,
    sievePanel(g),
    incidentPanel(ctx, g, members),
    g.verdict_reason ? ui.panel(t("alerts.reason"), h("div", { class: "prose wrap" }, g.verdict_reason)) : null,
    ui.kv([
      [t("alerts.col.signature"), h("span", { class: "wrap" }, g.signature)],
      [t("alerts.col.entity"), g.entity_kind === "none" || !g.entity ? null : h("span", { class: "row wrapping" }, icon(g.entity_kind === "host" ? "host" : "sensor"), h("span", { class: "mono wrap" }, g.entity), h("span", { class: "faint" }, tk("alerts.entity", g.entity_kind)))],
      [t("alerts.col.count"), h("span", { class: "mono" }, fmt.num(g.count))],
      [t("alerts.first_seen"), ui.time(g.first_seen, "dt")],
      [t("alerts.last_seen"), ui.time(g.last_seen, "dt")],
      [t("alerts.triaged_at"), g.triaged_at ? ui.time(g.triaged_at, "dt") : null],
      [t("alerts.col.techniques"), g.technique_ids.length ? h("span", { class: "row wrapping" }, g.technique_ids.map((id) => ui.technique(id, ctx.op.name))) : null],
      [t("alerts.mission"), g.mission ? h("span", { class: "row wrapping" }, h("a", { href: ctx.hrefMission(g.mission.id) }, short(g.mission.id)), ui.badge("mission", g.mission.status)) : null],
      [t("alerts.ledger"), g.ledger_id ? h("a", { class: "mono", href: ctx.href("ledger", { row: g.ledger_id }) }, short(g.ledger_id)) : null],
      ["id", ui.ref(g.ref, g.id)],
    ]),
    ui.note(t("alerts.note"), "", "lock"),
  ];
  const triageButton = ui.gated(ctx, "analyst", ui.button(sieved ? t("alerts.triage_anyway") : t("alerts.triage_group"), {
    glyph: "play", kind: missionLink ? "" : "primary", disabled: g.state === "triaging", dataset: { fkey: "triage-group" },
    onclick: (event) => triageByHand(ctx, { group: g.id, name: g.signature, button: event.currentTarget }),
  }));
  const wholeIncident = (members || []).length > 1 && g.incident
    ? ui.gated(ctx, "analyst", ui.button(t("alerts.triage_incident"), {
      glyph: "play", disabled: g.state === "triaging", dataset: { fkey: "triage-incident" },
      onclick: (event) => triageByHand(ctx, { incident: g.incident.id, name: `${g.incident.signatures[0]} (+${g.incident.size - 1}) @ ${g.entity}`, button: event.currentTarget }),
    }))
    : null;
  return ui.drawer({
    title: g.signature, kicker: h("span", { class: "chip mono" }, g.ref), classification: g.classification, onClose: close, body,
    actions: [missionLink, wholeIncident, triageButton],
  });
}

// ---------------------------------------------------------------- screen

function header(ctx) {
  const sync = ui.gated(ctx, "analyst", ui.button(t("alerts.sync"), { glyph: "refresh", title: t("alerts.sync_title"), onclick: (event) => run(ctx, { kind: "alert_sync" }, event.currentTarget) }));
  const next = ui.gated(ctx, "analyst", ui.button(t("alerts.triage"), { glyph: "play", kind: "primary", title: t("alerts.triage_hint"), onclick: (event) => triageNext(ctx, event.currentTarget) }));
  return ui.viewHead({ title: t("nav.alerts"), sub: ctx.op.name, classification: ctx.op.classification, actions: [sync, next] });
}

const entityChip = (g) => (g.entity ? h("span", { class: "chip mono", title: tk("alerts.entity", g.entity_kind) }, icon(g.entity_kind === "ip" ? "sensor" : "host"), g.entity) : h("span", { class: "faint" }, "–"));

const techniquesCell = (ctx, ids) => (ids.length
  ? h("span", { class: "row", style: { gap: "4px", "flex-wrap": "nowrap" } }, ids.slice(0, 2).map((id) => ui.technique(id, ctx.op.name)), ids.length > 2 ? h("span", { class: "faint", title: ids.slice(2).join(", ") }, `+${ids.length - 2}`) : null)
  : h("span", { class: "faint" }, "–"));

/** Why a waiting group was set aside, in the user's language: the sieve never hides a group. */
function whyLine(g) {
  const pre = g.pretriage;
  if (g.state !== "new" || !pre || pre.disposition === "to_triage") return null;
  return h("div", { class: "faint wrap", style: { "font-size": "var(--fs-12)" } }, pre.reasons.map(reasonText).join(" "));
}

function groupRow(ctx, g, members, selected, nested) {
  const sieved = g.state === "new" && g.pretriage && g.pretriage.disposition !== "to_triage";
  const mission = g.mission ? h("a", { href: ctx.hrefMission(g.mission.id), title: t("alerts.open_mission") }, icon("missions"), " ", t("action.open")) : null;
  const anyway = sieved ? ui.gated(ctx, "analyst", ui.button(t("alerts.triage_anyway"), { class: "small", glyph: "play", onclick: (event) => triageByHand(ctx, { group: g.id, name: g.signature, button: event.currentTarget }) })) : null;
  const cells = [
    ["fit", ui.severity(g.severity)],
    ["", h("div", { class: "col", style: { gap: "2px" } },
      h("span", { class: "row", style: { "flex-wrap": "nowrap", gap: "6px" } }, h("span", { class: "clip", style: { "min-width": "16ch" }, title: g.signature }, g.signature), inheritedChip(g)), whyLine(g))],
    ["fit", entityChip(g)],
    ["fit num", fmt.num(g.count)],
    ["fit", ui.time(g.last_seen, "rel")],
    ["fit", h("span", { class: "row", style: { gap: "6px", "flex-wrap": "nowrap" } }, dispositionChip(g.pretriage), scoreMark(g.pretriage && g.pretriage.score))],
    ["fit opt", techniquesCell(ctx, g.technique_ids)],
    ["fit", h("span", { class: "row", style: { gap: "6px", "flex-wrap": "nowrap" } }, stateTag(g.state), g.verdict ? verdictLine(g) : null)],
    ["fit", h("span", { class: "row", style: { gap: "6px", "flex-wrap": "nowrap" } }, mission, anyway)],
  ];
  return h("tr", {
    class: nested ? "member" : "", "aria-selected": g.ref === selected ? "true" : null, tabindex: "-1",
    dataset: { navItem: "1", fkey: `row-${g.ref}`, incident: g.incident ? g.incident.id : null },
    onclick: (event) => { if (!event.target.closest("a,button,input,select")) ctx.setQuery({ g: g.ref }); },
  }, cells.map(([cls, node]) => h("td", { class: cls }, node)));
}

/** Verdict column of an incident row: the shared one, or how many members are done. */
function incidentVerdict(members) {
  const done = members.filter((m) => m.state === "triaged").length;
  const keys = new Set(members.map((m) => `${m.state}|${m.verdict}|${m.assessment}|${m.review && m.review.verdict}`));
  if (keys.size === 1) {
    const first = members[0];
    return h("span", { class: "row", style: { gap: "6px", "flex-wrap": "nowrap" } }, stateTag(first.state), first.verdict ? verdictLine(first) : null);
  }
  return ui.tag(t("alerts.incident_progress", { done: done, n: members.length }), done === members.length ? "green" : "blue", done === members.length ? "check" : "dots");
}

function incidentRows(ctx, inc, selected) {
  const members = inc.members;
  const open = expanded.has(inc.id) || members.some((m) => m.ref === selected);
  const top = members[0];
  const pre = { disposition: inc.disposition, reasons: [], score: inc.score };
  const worst = members.reduce((a, b) => (severityRank(b.severity) < severityRank(a.severity) ? b : a), members[0]);
  const techniques = [...new Set(members.flatMap((m) => m.technique_ids))];
  const reasons = members.filter((m) => m.pretriage && m.pretriage.disposition === inc.disposition).flatMap((m) => m.pretriage.reasons).slice(0, 3);
  const disposition = dispositionChip({ ...pre, reasons }, inc.disposition);
  const head = h("tr", { class: "incident-head", dataset: { incident: inc.id } });
  const memberRows = members.map((m) => groupRow(ctx, m, members, selected, true));
  for (const row of memberRows) row.hidden = !open;
  const toggle = h("button", { type: "button", class: "btn ghost icon-only", "aria-expanded": String(open), "aria-label": t("alerts.incident_toggle"), title: t("alerts.incident_toggle"),
    onclick: () => {
      if (expanded.has(inc.id)) expanded.delete(inc.id); else expanded.add(inc.id);
      const now = expanded.has(inc.id);
      toggle.setAttribute("aria-expanded", String(now));
      toggle.replaceChildren(icon(now ? "chevdown" : "chevron"));
      for (const row of memberRows) row.hidden = !now;
    } }, icon(open ? "chevdown" : "chevron"));
  const cells = [
    ["fit", h("span", { class: "row", style: { gap: "4px", "flex-wrap": "nowrap" } }, toggle, ui.severity(worst.severity))],
    ["", h("div", { class: "col", style: { gap: "2px" } },
      h("span", { class: "row", style: { "flex-wrap": "nowrap", gap: "6px" } }, h("strong", { class: "clip", style: { "min-width": "16ch" }, title: inc.signatures.join("\n") }, top.signature),
        h("span", { class: "chip", title: inc.signatures.join("\n") }, t("alerts.incident_size", { n: inc.size }))),
      h("div", { class: "faint" }, t("alerts.incident_window", { from: fmt.dt(inc.first_seen), to: fmt.dt(inc.last_seen) })))],
    ["fit", entityChip(top)],
    ["fit num", fmt.num(members.reduce((sum, m) => sum + m.count, 0))],
    ["fit", ui.time(inc.last_seen, "rel")],
    ["fit", h("span", { class: "row", style: { gap: "6px", "flex-wrap": "nowrap" } }, disposition, scoreMark(inc.score))],
    ["fit opt", techniquesCell(ctx, techniques)],
    ["fit", incidentVerdict(members)],
    ["fit", ui.gated(ctx, "analyst", ui.button(t("alerts.triage_incident"), { class: "small", glyph: "play", title: t("alerts.triage_incident_hint"),
      onclick: (event) => triageByHand(ctx, { incident: inc.id, name: `${top.signature} (+${inc.size - 1}) @ ${top.entity}`, button: event.currentTarget }) }))],
  ];
  for (const [cls, node] of cells) head.append(h("td", { class: cls }, node));
  return [head, ...memberRows];
}

function table(ctx, incidents, selected) {
  const head = h("thead", {}, h("tr", {}, [
    ["fit", t("alerts.col.severity")], ["", t("alerts.col.signature")], ["fit", t("alerts.col.entity")], ["fit num", t("alerts.col.count")], ["fit", t("alerts.col.last_seen")],
    ["fit", t("alerts.col.sieve")], ["fit opt", t("alerts.col.techniques")], ["fit", t("alerts.col.verdict")], ["fit", t("alerts.col.actions")],
  ].map(([cls, label]) => h("th", { class: cls, scope: "col" }, label))));
  const body = h("tbody");
  for (const inc of incidents) {
    if (inc.members.length === 1) {
      body.append(groupRow(ctx, inc.members[0], inc.members, selected, false));
      continue;
    }
    body.append(...incidentRows(ctx, inc, selected));
  }
  return h("div", { class: "table-wrap" }, h("table", { class: "data incidents", "aria-label": t("nav.alerts") }, head, body));
}

export function view(ctx) {
  const q = ctx.q;
  const close = () => ctx.setQuery({ g: null });
  const body = ui.loader(
    () => api.get(`/api/operations/${ctx.op.id}/alerts/incidents?limit=${ALERTS_LIMIT}`, 5),
    (incidents) => {
      const everyGroup = incidents.flatMap((i) => i.members);
      const selected = q.g ? everyGroup.find((g) => g.ref === q.g) : null;
      if (selected) {
        const mine = incidents.find((i) => i.members.some((m) => m.ref === selected.ref));
        ctx.drawer(drawerFor(ctx, selected, mine ? mine.members : [selected], close));
      } else if (q.g) ctx.drawer(ui.drawer({ title: t("state.not_found"), onClose: close, body: ui.note(t("alerts.not_found"), "amber", "warning") }));

      if (!everyGroup.length) {
        return ui.empty(t("alerts.empty_title"), t("alerts.empty_text"), { icon: "alerts", command: `ogar alerts sync -o ${ctx.op.name}` });
      }
      const kind = KINDS.includes(q.k) ? q.k : "queue";
      const verdict = VERDICTS.includes(q.v) ? q.v : "";
      const needle = (q.q || "").toLowerCase();
      const inKind = (g) => (kind === "all" ? true : kind === "log_rule" ? g.kind === "log_rule" : QUEUE_KINDS.includes(g.kind));
      const matches = (g) => !needle || `${g.signature} ${g.entity} ${g.ref}`.toLowerCase().includes(needle);
      // the filters pick groups; an incident is shown with the members that passed them
      const filtered = incidents
        .map((inc) => ({ ...inc, members: inc.members.filter((g) => inKind(g) && matches(g) && (!verdict || g.verdict === verdict)) }))
        .filter((inc) => inc.members.length);
      const bucketOf = (inc) => inc.bucket;
      const counts = Object.fromEntries(SEGMENTS.map((s) => [s, s === "all" ? filtered.length : filtered.filter((inc) => bucketOf(inc) === s).length]));
      // an old link (?st=new) or no choice: the segment with work in it
      const legacy = q.st === "new" ? "to_triage" : "";
      const asked = SEGMENTS.includes(q.s) ? q.s : legacy;
      const segment = asked || (counts.to_triage ? "to_triage" : counts.sieved ? "sieved" : "all");
      const shown = filtered.filter((inc) => segment === "all" || bucketOf(inc) === segment);
      const kindCounts = { queue: everyGroup.filter(inQueue).length, log_rule: everyGroup.filter((g) => g.kind === "log_rule").length, all: everyGroup.length };
      const verdictCounts = Object.fromEntries(VERDICTS.map((v) => [v, everyGroup.filter((g) => g.verdict === v && inKind(g) && matches(g)).length]));
      const truncated = incidents.length >= ALERTS_LIMIT;
      return [
        ui.note(t("alerts.info"), "", "lock"),
        h("div", { style: { height: "8px" } }),
        h("div", { class: "toolbar" },
          ui.search(q.q, (value) => ctx.setQuery({ q: value || null }), t("alerts.filter")),
          ui.segmented(SEGMENTS.map((s) => ({ value: s, label: tk("alerts.segment", s), count: counts[s] })), segment, (value) => ctx.setQuery({ s: value, st: null }), t("alerts.segment_filter")),
          ui.segmented([{ value: "", label: t("alerts.verdict_any"), count: everyGroup.filter((g) => inKind(g) && matches(g)).length }, ...VERDICTS.map((v) => ({ value: v, label: tk("alerts.verdict", v), count: verdictCounts[v] }))], verdict, (value) => ctx.setQuery({ v: value || null }), t("alerts.verdict_filter")),
          ui.segmented(KINDS.map((k) => ({ value: k, label: tk("alerts.kinds", k), count: kindCounts[k] })), kind, (value) => ctx.setQuery({ k: value === "queue" ? null : value }), t("alerts.kind_filter"))),
        segment === "sieved" ? h("div", { style: { "margin-bottom": "8px" } }, ui.note(t("alerts.sieved_note"), "violet", "eyeoff")) : null,
        truncated ? h("div", { style: { "margin-bottom": "8px" } }, ui.note(t("alerts.truncated", { n: ALERTS_LIMIT }), "amber", "warning")) : null,
        kind === "log_rule" ? h("div", { style: { "margin-bottom": "8px" } }, ui.note(t("alerts.log_rule_hint"), "violet", "eyeoff")) : null,
        shown.length ? table(ctx, shown, q.g) : ui.empty(t("state.no_match"), null, { compact: true, icon: "filter" }),
      ];
    }, { lines: 8 });
  return [header(ctx), body];
}
