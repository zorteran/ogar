// Alerts: the standing alert-triage queue (ADR-022). Groups (one signature on one host) read
// from the SIEM, their triage state and verdict. OGAR never changes an alert in the SIEM: a
// verdict exists only here. Reading and triage run as jobs (jobs.js); the list reloads when
// a job finishes.

import * as api from "../api.js";
import { h, icon } from "../dom.js";
import {
  ALERTS_LIMIT, QUEUE_KINDS, STATES, VERDICTS, inQueue, kindLabel, severityRank, stateTag, verdictBadge,
} from "../alerts.js";
import { fmt, t, tk } from "../i18n.js";
import * as jobs from "../jobs.js";
import * as ui from "../ui.js";

const short = (id) => String(id || "").replace(/-/g, "").slice(0, 8);
const KINDS = ["queue", "log_rule", "all"]; // value of the kind filter: default, only log rules, everything

/** Start a job; the shell toasts the outcome and the jobs chip follows it. Refusals are toasted already. */
function run(ctx, body, button) {
  if (button) button.disabled = true;
  jobs.startJob(ctx, body).catch(() => {}).finally(() => { if (button) button.disabled = false; });
}

async function triage(ctx, { group = null, name = null, button = null } = {}) {
  const confirmed = await ui.confirm({
    title: group ? t("alerts.triage_group_title") : t("alerts.triage_title"),
    body: [
      group ? h("strong", { class: "wrap" }, name) : null,
      ui.note(group ? t("alerts.triage_group_note", { actor: ctx.session.actor }) : t("alerts.triage_note", { actor: ctx.session.actor }), "", "info"),
    ],
    confirmLabel: t("alerts.triage_start"),
  });
  if (confirmed) run(ctx, group ? { kind: "alert_triage", group } : { kind: "alert_triage" }, button);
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

function relatedMarker(g) {
  const related = g.related || [];
  if (!related.length) return null;
  const node = h("span", { class: "chip", title: related.map((r) => `${r.signature} (${tk("severity", r.severity)})`).join("\n") }, t("alerts.related_n", { n: related.length }));
  return node;
}

function relatedPanel(ctx, g) {
  const related = g.related || [];
  if (!related.length) return null;
  return ui.panel(t("alerts.related_title", { n: related.length }), [
    h("p", { class: "faint", style: { margin: "0 0 6px" } }, t("alerts.related_help")),
    h("ul", { class: "list" }, related.map((r) => h("li", {}, ui.severity(r.severity),
      h("div", { class: "grow wrap" }, h("a", { href: ctx.hrefWith({ g: r.ref }) }, r.signature), h("span", { class: "faint mono" }, ` ${r.ref}`)),
      stateTag(r.state), verdictBadge(r.verdict)))),
  ]);
}

function drawerFor(ctx, g, close) {
  const missionLink = g.mission ? ui.linkButton(t("alerts.open_mission"), ctx.hrefMission(g.mission.id), { glyph: "missions" }) : null;
  const body = [
    h("div", { class: "row wrapping" }, ui.severity(g.severity), stateTag(g.state), verdictBadge(g.verdict, g.verdict_reason), h("span", { class: "chip" }, kindLabel(g.kind)), ui.classification(g.classification)),
    g.kind === "log_rule" ? ui.note(t("alerts.log_rule_hint"), "violet", "eyeoff") : null,
    g.state === "failed" ? ui.note([h("strong", {}, t("alerts.failed")), h("div", { class: "prose mono wrap", style: { "margin-top": "4px" } }, g.error || "–")], "red", "cross") : null,
    g.verdict === "explained" ? ui.note(t("alerts.explained_note"), "blue", "check") : null,
    g.inherited_from ? ui.note(t("alerts.inherited_note", { op: g.inherited_from.operation, mission: short(g.inherited_from.mission_id), when: fmt.dt(g.inherited_from.triaged_at) }), "blue", "arrowright") : null,
    relatedPanel(ctx, g),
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
  const triageButton = ui.gated(ctx, "analyst", ui.button(t("alerts.triage_group"), {
    glyph: "play", kind: missionLink ? "" : "primary", disabled: g.state === "triaging", dataset: { fkey: "triage-group" },
    onclick: (event) => triage(ctx, { group: g.id, name: g.signature, button: event.currentTarget }),
  }));
  return ui.drawer({
    title: g.signature, kicker: h("span", { class: "chip mono" }, g.ref), classification: g.classification, onClose: close, body,
    actions: [missionLink, triageButton],
  });
}

// ---------------------------------------------------------------- screen

function header(ctx) {
  const sync = ui.gated(ctx, "analyst", ui.button(t("alerts.sync"), { glyph: "refresh", title: t("alerts.sync_title"), onclick: (event) => run(ctx, { kind: "alert_sync" }, event.currentTarget) }));
  const next = ui.gated(ctx, "analyst", ui.button(t("alerts.triage"), { glyph: "play", kind: "primary", title: t("alerts.triage_hint"), onclick: (event) => triage(ctx, { button: event.currentTarget }) }));
  return ui.viewHead({ title: t("nav.alerts"), sub: ctx.op.name, classification: ctx.op.classification, actions: [sync, next] });
}

function table(ctx, rows, selected) {
  const columns = [
    { label: t("alerts.col.severity"), cls: "fit", sort: (g) => severityRank(g.severity), render: (g) => ui.severity(g.severity) },
    { label: t("alerts.col.signature"), sort: (g) => g.signature.toLowerCase(), render: (g) => h("span", { class: "row", style: { "flex-wrap": "nowrap", gap: "6px" } }, h("span", { class: "clip", style: { "min-width": "16ch" }, title: g.signature }, g.signature), inheritedChip(g), relatedMarker(g)) },
    { label: t("alerts.col.entity"), cls: "fit", sort: (g) => g.entity.toLowerCase(), render: (g) => (g.entity ? h("span", { class: "chip mono", title: tk("alerts.entity", g.entity_kind) }, icon(g.entity_kind === "ip" ? "sensor" : "host"), g.entity) : h("span", { class: "faint" }, "–")) },
    { label: t("alerts.col.count"), cls: "fit num", sort: (g) => g.count, render: (g) => fmt.num(g.count) },
    { label: t("alerts.col.last_seen"), cls: "fit", sort: (g) => g.last_seen, render: (g) => ui.time(g.last_seen, "rel") },
    { label: t("alerts.col.techniques"), cls: "fit opt", render: (g) => (g.technique_ids.length
      ? h("span", { class: "row", style: { gap: "4px", "flex-wrap": "nowrap" } }, g.technique_ids.slice(0, 2).map((id) => ui.technique(id, ctx.op.name)), g.technique_ids.length > 2 ? h("span", { class: "faint", title: g.technique_ids.slice(2).join(", ") }, `+${g.technique_ids.length - 2}`) : null)
      : h("span", { class: "faint" }, "–")) },
    { label: t("alerts.col.state"), cls: "fit", sort: (g) => STATES.indexOf(g.state), render: (g) => stateTag(g.state) },
    { label: t("alerts.col.verdict"), cls: "fit", sort: (g) => VERDICTS.indexOf(g.verdict), render: (g) => verdictBadge(g.verdict, g.verdict_reason) },
    { label: t("alerts.col.mission"), cls: "fit opt", render: (g) => (g.mission ? h("a", { href: ctx.hrefMission(g.mission.id), title: t("alerts.open_mission") }, icon("missions"), " ", t("action.open")) : h("span", { class: "faint" }, "–")) },
  ];
  return ui.table(columns, rows, {
    key: (g) => g.ref, selected, label: t("nav.alerts"), onOpen: (g) => ctx.setQuery({ g: g.ref }),
    empty: ui.empty(t("state.no_match"), null, { compact: true, icon: "filter" }),
  });
}

export function view(ctx) {
  const q = ctx.q;
  const close = () => ctx.setQuery({ g: null });
  const body = ui.loader(
    () => api.get(`/api/operations/${ctx.op.id}/alerts?limit=${ALERTS_LIMIT}`, 5),
    (groups) => {
      const selected = q.g ? groups.find((g) => g.ref === q.g) : null;
      if (selected) ctx.drawer(drawerFor(ctx, selected, close));
      else if (q.g) ctx.drawer(ui.drawer({ title: t("state.not_found"), onClose: close, body: ui.note(t("alerts.not_found"), "amber", "warning") }));

      if (!groups.length) {
        return ui.empty(t("alerts.empty_title"), t("alerts.empty_text"), { icon: "alerts", command: `ogar alerts sync -o ${ctx.op.name}` });
      }
      const kind = KINDS.includes(q.k) ? q.k : "queue";
      const state = STATES.includes(q.st) ? q.st : "";
      const verdict = VERDICTS.includes(q.v) ? q.v : "";
      const needle = (q.q || "").toLowerCase();
      const kindCounts = { queue: groups.filter(inQueue).length, log_rule: groups.filter((g) => g.kind === "log_rule").length, all: groups.length };
      const inKind = (g) => (kind === "all" ? true : kind === "log_rule" ? g.kind === "log_rule" : QUEUE_KINDS.includes(g.kind));
      const matches = (g) => !needle || `${g.signature} ${g.entity} ${g.ref}`.toLowerCase().includes(needle);
      const base = groups.filter((g) => inKind(g) && matches(g));
      const stateCounts = Object.fromEntries(STATES.map((s) => [s, base.filter((g) => g.state === s && (!verdict || g.verdict === verdict)).length]));
      const verdictCounts = Object.fromEntries(VERDICTS.map((v) => [v, base.filter((g) => g.verdict === v && (!state || g.state === state)).length]));
      const rows = base.filter((g) => (!state || g.state === state) && (!verdict || g.verdict === verdict));
      const truncated = groups.length >= ALERTS_LIMIT;
      return [
        ui.note(t("alerts.info"), "", "lock"),
        h("div", { style: { height: "8px" } }),
        h("div", { class: "toolbar" },
          ui.search(q.q, (value) => ctx.setQuery({ q: value || null }), t("alerts.filter")),
          ui.segmented([{ value: "", label: t("filter.all"), count: base.filter((g) => !verdict || g.verdict === verdict).length }, ...STATES.map((s) => ({ value: s, label: tk("alerts.state", s), count: stateCounts[s] }))], state, (value) => ctx.setQuery({ st: value || null }), t("alerts.state_filter")),
          ui.segmented([{ value: "", label: t("alerts.verdict_any"), count: base.filter((g) => !state || g.state === state).length }, ...VERDICTS.map((v) => ({ value: v, label: tk("alerts.verdict", v), count: verdictCounts[v] }))], verdict, (value) => ctx.setQuery({ v: value || null }), t("alerts.verdict_filter")),
          ui.segmented(KINDS.map((k) => ({ value: k, label: tk("alerts.kinds", k), count: kindCounts[k] })), kind, (value) => ctx.setQuery({ k: value === "queue" ? null : value }), t("alerts.kind_filter"))),
        truncated ? h("div", { style: { "margin-bottom": "8px" } }, ui.note(t("alerts.truncated", { n: ALERTS_LIMIT }), "amber", "warning")) : null,
        kind === "log_rule" ? h("div", { style: { "margin-bottom": "8px" } }, ui.note(t("alerts.log_rule_hint"), "violet", "eyeoff")) : null,
        table(ctx, rows, q.g),
      ];
    }, { lines: 8 });
  return [header(ctx), body];
}
