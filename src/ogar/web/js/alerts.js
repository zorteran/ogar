// Alert-triage queue (ADR-022): vocabulary and small pieces shared by the Alerts screen, the
// jobs panel and the shell's rail counter. OGAR only reads alerts; a verdict lives in OGAR.

import { h } from "./dom.js";
import { tk } from "./i18n.js";
import * as ui from "./ui.js";

export const ALERTS_LIMIT = 1000; // the API maximum: more would be silently cut, so say so
export const STATES = ["new", "triaging", "triaged", "failed"];
export const VERDICTS = ["true_positive", "explained", "false_positive", "needs_review"];
/** Kinds the queue works on by itself; ``log_rule`` groups are listed but left to a human. */
export const QUEUE_KINDS = ["detection_engine", "sensor"];
export const SEVERITY_RANK = ["critical", "high", "medium", "low", "info", "unknown"];

const STATE_LOOK = { new: ["blue", "dots"], triaging: ["accent", "play"], triaged: ["green", "check"], failed: ["red", "cross"] };
const VERDICT_LOOK = { true_positive: ["red", "diamond"], explained: ["blue", "check"], false_positive: ["green", "circle"], needs_review: ["amber", "half"] };

export const inQueue = (group) => QUEUE_KINDS.includes(group.kind);

/** Groups waiting for triage that the queue itself would pick up (the rail counter). */
export const newCount = (groups) => groups.filter((g) => g.state === "new" && inQueue(g)).length;

export function stateTag(state) {
  const [tone, glyph] = STATE_LOOK[state] || ["grey", "dots"];
  return ui.tag(tk("alerts.state", state), tone, glyph);
}

export function verdictBadge(verdict, reason) {
  if (!verdict) return h("span", { class: "faint" }, "–");
  const [tone, glyph] = VERDICT_LOOK[verdict] || ["grey", "dots"];
  const node = ui.tag(tk("alerts.verdict", verdict), tone, glyph);
  if (reason) node.title = reason;
  return node;
}

/** Reasons in ``skipped`` of an alert_triage result, in the order a human cares about. */
export const SKIP_REASONS = ["day_budget", "run_budget", "severity", "kind"];

export const skipText = (reason) => (SKIP_REASONS.includes(reason) ? tk("alerts.skip", reason) : reason);

export const kindLabel = (kind) => tk("alerts.kind", kind);

export const severityRank = (value) => {
  const index = SEVERITY_RANK.indexOf(value);
  return index < 0 ? SEVERITY_RANK.length : index;
};
