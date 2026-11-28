// "What next": the getting-started checklist of the operation dashboard. Every state is derived
// here from data the dashboard already loads (summary, environment, inventory, alert counts,
// findings, actions); a step whose state the API cannot tell is shown without a tick instead of a
// guess. Nothing in this file writes anything: buttons open the place where the work is done.

import * as api from "./api.js";
import { FINDINGS_LIMIT } from "./findings.js";
import { clear, h, icon } from "./dom.js";
import { t, tk } from "./i18n.js";
import { discoveryButton } from "./jobs.js";
import * as prefs from "./prefs.js";
import * as ui from "./ui.js";
import { newMission } from "./views/missions.js";
import { scopeDialog } from "./wizard.js";

const sum = (bucket) => Object.values(bucket || {}).reduce((a, b) => a + b, 0);

/** The ordered steps, as shown. Used by the static test for translations. */
export const STEP_IDS = ["scope", "discovery", "inventory", "alerts", "mission", "review", "detection", "approval", "emulation", "report"];

/** Everything the panel needs; the secondary requests fail soft (null = unknown, not an error). */
export function load(base) {
  const soft = (path, ttl) => api.get(path, ttl).catch(() => null);
  return Promise.all([
    api.get(`${base}/summary`),
    soft(`${base}/environment`, 60),
    soft(`${base}/inventory`, 60),
    soft(`${base}/alerts/counts`, 5),
    soft(`${base}/findings?review=any&limit=${FINDINGS_LIMIT}`, 15),
    soft(`${base}/actions`, 5),
  ]).then(([summary, environment, inventory, alerts, findings, actions]) => ({ summary, environment, inventory, alerts, findings, actions }));
}

/**
 * Steps with their state. status: "done" | "todo" (required, not done) | "later" (nothing to do yet,
 * or unknown) | "optional". Which "todo" is *the* next one is decided by the order alone.
 * ``cta`` names the button text (a key under next.s.<id>), ``n`` its number.
 */
export function steps(d) {
  const missions = sum(d.summary.missions);
  const found = d.findings;
  const unreviewed = found ? found.filter((f) => !f.review).length : null;
  const confirmed = found ? found.filter((f) => f.review && f.review.verdict === "confirmed") : null;
  const candidates = sum(d.summary.detections);
  const pending = d.summary.actions.pending || 0;
  const env = d.environment;
  const discovered = env
    ? env.nodes.some((n) => ["data_source", "sensor", "remote_cluster"].includes(n.kind)) || env.field_count > 0
    : null;
  const counts = d.alerts;
  const triaged = counts ? (counts.by_state.triaged || 0) + (counts.by_state.triaging || 0) : null;
  const emulated = d.actions ? d.actions.some((a) => a.kind === "emulation.run" && a.status === "executed") : false;

  const list = [
    { id: "scope", status: "done" },
    { id: "discovery", status: discovered === null ? "later" : discovered ? "done" : "todo" },
    { id: "inventory", status: d.inventory && d.inventory.inventory ? "done" : "optional" },
    // once a mission exists, alert triage is a side track rather than a blocker
    { id: "alerts", status: counts === null ? "later" : triaged > 0 ? "done" : missions > 0 ? "optional" : "todo", cta: counts && counts.incidents.to_triage ? "cta_new" : "cta", n: counts ? counts.incidents.to_triage : 0 },
    { id: "mission", status: missions > 0 ? "done" : "todo" },
    {
      id: "review",
      status: found === null || !found.length ? "later" : unreviewed > 0 ? "todo" : "done",
      cta: found === null || !found.length ? "cta_none" : unreviewed > 0 ? "cta" : "cta_all",
      n: unreviewed || 0,
    },
    { id: "detection", status: candidates > 0 ? "done" : confirmed && confirmed.length ? "todo" : "later", cta: candidates > 0 || !(confirmed && confirmed.length) ? "cta" : "cta_make" },
    // "done" only after something was decided; with nothing requested yet there is nothing to tick
    { id: "approval", status: pending > 0 ? "todo" : sum(d.summary.actions) > 0 ? "done" : "later", cta: pending > 0 ? "cta_n" : "cta", n: pending },
    { id: "emulation", status: emulated ? "done" : "optional" },
    { id: "report", status: "later" }, // reading a report leaves no trace the UI can see
  ];
  return list;
}

/** Where a step's button leads, from the data (never a guess about what the user has seen). */
function button(ctx, step, d, primary) {
  const kind = primary ? "primary" : undefined;
  const label = tk("next.s", `${step.id}.${step.cta || "cta"}`, { n: step.n });
  const go = (screen, query, glyph) => ui.linkButton(label, ctx.href(screen, query), { kind, glyph });
  switch (step.id) {
    case "scope": return ui.gated(ctx, "lead", ui.button(label, { kind, glyph: "field", onclick: () => scopeDialog(ctx) }));
    case "discovery": return discoveryButton(ctx, { kind });
    case "inventory": return go("environment", null, "environment");
    case "alerts": return go("alerts", step.n ? { s: "to_triage" } : null, "alerts");
    case "mission": return ui.gated(ctx, "analyst", ui.button(label, { kind, glyph: "plus", onclick: () => newMission(ctx) }));
    case "review": return go("missions", step.cta === "cta_none" ? null : step.cta === "cta_all" ? { tab: "findings", review: "any" } : { tab: "findings" }, "finding");
    case "detection": {
      const first = step.cta === "cta_make" ? d.findings.find((f) => f.review && f.review.verdict === "confirmed") : null;
      return first ? ui.linkButton(label, ctx.hrefMission(first.mission_id, { n: first.ref }), { kind, glyph: "finding" }) : go("detections", null, "detections");
    }
    case "approval": return go("actions", null, "actions");
    case "emulation": return go("detections", null, "detections");
    default: return go("reports", null, "reports");
  }
}

const SHOWN = {
  done: { tone: "green", glyph: "check" },
  next: { tone: "accent", glyph: "arrowright" },
  later: { tone: "grey", glyph: "clock" },
  optional: { tone: "blue", glyph: "dots" },
};

/** The panel (or its one-line form). Collapse is remembered per operation, best effort. */
export function panel(ctx, d) {
  if (ui.isReadOnly(ctx.op)) { // an archived operation has nothing to start: one line, no checklist
    return h("div", { class: "note next-line", role: "status" }, icon("archive"), h("div", { class: "grow wrap" }, t("next.archived")));
  }
  const key = `next-${ctx.op.id}`;
  const list = steps(d);
  const next = list.find((s) => s.status === "todo") || null;
  const shown = (step) => (step.status === "todo" ? (step === next ? "next" : "later") : step.status);
  let min = prefs.read(key) === "min";
  let reopened = false; // "all set" shows a line; the user may still ask for the list
  const box = h("div", { class: "next-box" });

  const toggle = (collapse, label) => ui.button(label, { class: "small", glyph: collapse ? "chevron" : "chevdown", "aria-expanded": String(!collapse), onclick: () => {
    min = collapse;
    reopened = !collapse;
    prefs.write(key, collapse ? "min" : null);
    paint();
  } });

  const line = () => {
    if (!next) {
      return h("div", { class: "note next-line", role: "status" }, icon("check"),
        h("div", { class: "grow wrap" }, t("next.all_set"), " ", h("a", { href: ctx.href("reports") }, t("next.all_set_reports"))),
        toggle(false, t("next.show")));
    }
    const step = tk("next.s", `${next.id}.name`);
    return h("div", { class: "note next-line", role: "status" }, icon("arrowright"),
      h("div", { class: "grow wrap" }, h("strong", {}, t("next.summary", { step }))),
      button(ctx, next, d, true), toggle(false, t("next.show")));
  };

  const full = () => {
    const rows = list.map((step) => {
      const state = shown(step);
      const look = SHOWN[state];
      const isNext = state === "next";
      return h("li", { class: ["next-step", `is-${state}`], "aria-current": isNext ? "step" : null, dataset: { step: step.id, state } },
        h("span", { class: "next-state" }, ui.tag(tk("next.state", state), look.tone, look.glyph)),
        h("div", { class: "next-text" }, h("strong", {}, tk("next.s", `${step.id}.name`)), h("div", { class: "muted wrap" }, tk("next.s", `${step.id}.desc`))),
        h("div", { class: "next-act" }, button(ctx, step, d, isNext)));
    });
    return ui.panel(t("next.title"), [
      h("p", { class: "faint", style: { "margin-bottom": "8px" } }, t("next.intro")),
      h("ol", { class: "next-list", "aria-label": t("next.title") }, rows),
    ], toggle(true, t("next.hide")), { class: "next-panel" });
  };

  const paint = () => clear(box, min || (!next && !reopened) ? line() : full());
  paint();
  return box;
}
