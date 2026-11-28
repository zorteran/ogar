// Alert-triage queue (ADR-022, ADR-026): vocabulary and small pieces shared by the Alerts screen,
// the jobs panel and the shell's rail counter. OGAR only reads alerts; a verdict lives in OGAR.
//
// The verdict says the event happened ("event confirmed"), not that it matters: the second axis
// (assessment: malicious / explained / unassessed, and the analyst's review) sits next to it.

import { h } from "./dom.js";
import { has, t, tk } from "./i18n.js";
import * as ui from "./ui.js";

export const ALERTS_LIMIT = 1000; // the API maximum: more would be silently cut, so say so
export const STATES = ["new", "triaging", "triaged", "failed"];
export const VERDICTS = ["true_positive", "explained", "false_positive", "needs_review"];
/** The first sieve (ADR-026), in rule order: the first rule that matches wins. */
export const DISPOSITIONS = ["to_triage", "emulation", "known_incident", "expected", "recurring"];
/** Kinds the queue works on by itself; ``log_rule`` groups are listed but left to a human. */
export const QUEUE_KINDS = ["detection_engine", "sensor"];
export const SEVERITY_RANK = ["critical", "high", "medium", "low", "info", "unknown"];

const STATE_LOOK = { new: ["blue", "dots"], triaging: ["accent", "play"], triaged: ["green", "check"], failed: ["red", "cross"] };
const VERDICT_LOOK = { true_positive: ["red", "diamond"], explained: ["blue", "check"], false_positive: ["green", "circle"], needs_review: ["amber", "half"] };
const DISPOSITION_LOOK = { to_triage: ["accent", "play"], emulation: ["violet", "trace"], known_incident: ["blue", "graph"], expected: ["blue", "check"], recurring: ["grey", "clock"] };
const ASSESSMENT_LOOK = { malicious: ["red", "diamond"], explained: ["blue", "check"], unassessed: ["grey", "dots"] };
const REVIEW_LOOK = { confirmed: ["red", "diamond"], false_positive: ["grey", "blocked"], benign: ["blue", "check"] };

export const inQueue = (group) => QUEUE_KINDS.includes(group.kind);

export function stateTag(state) {
  const [tone, glyph] = STATE_LOOK[state] || ["grey", "dots"];
  return ui.tag(tk("alerts.state", state), tone, glyph);
}

/** "Event confirmed" / "event not confirmed" / "explained" / "undecided": what the verdict means. */
export function verdictBadge(verdict, reason) {
  if (!verdict) return h("span", { class: "faint" }, "–");
  const [tone, glyph] = VERDICT_LOOK[verdict] || ["grey", "dots"];
  const node = ui.tag(tk("alerts.verdict", verdict), tone, glyph);
  node.title = [t("alerts.verdict_hint"), reason].filter(Boolean).join("\n");
  return node;
}

/** The second axis, read at view time: the assessment of the mission's supported hypotheses. */
export function assessmentChip(assessment) {
  if (!assessment) return null;
  const [tone, glyph] = ASSESSMENT_LOOK[assessment] || ["grey", "dots"];
  const node = ui.tag(tk("assessment", assessment), tone, glyph);
  node.title = `${t("assessment.tooltip")} ${tk("assessment.hint", assessment)}`;
  node.dataset.assessment = assessment;
  return node;
}

/** The analyst's review of the incident of the mission's findings, with the review's own label. */
export function reviewChip(review) {
  if (!review || !review.verdict) return null;
  const [tone, glyph] = REVIEW_LOOK[review.verdict] || ["grey", "dots"];
  const node = ui.tag(tk("review", review.verdict), tone, glyph);
  node.title = t("alerts.review_title", { who: review.reviewer || "?", reason: review.reason || "–" });
  node.dataset.review = review.verdict;
  return node;
}

/**
 * Verdict, then the second axis: "event confirmed · unassessed" until an analyst rates the
 * finding, "event confirmed · expected" after. A review wins over the assessment on the screen
 * (the assessment already follows it, so the pair never contradicts).
 */
export function verdictLine(g) {
  if (!g.verdict) return h("span", { class: "faint" }, "–");
  const second = reviewChip(g.review) || assessmentChip(g.assessment);
  return h("span", { class: "row", style: { gap: "4px", "flex-wrap": "nowrap" } }, verdictBadge(g.verdict, g.verdict_reason), second ? h("span", { class: "faint", "aria-hidden": "true" }, "·") : null, second);
}

/** One reason of the first sieve in the user's language (the server's English text as a fallback). */
export function reasonText(reason) {
  const key = `alerts.reason.${reason.code}`;
  if (!has(key)) return reason.text;
  const params = { ...(reason.params || {}) };
  // the server names codes (a verdict, a severity, a review); the screen names them in its language
  if (params.verdict_code) params.verdict = tk("alerts.verdict", params.verdict_code);
  if (reason.code === "known_incident_review" && params.verdict) params.verdict = tk("review", params.verdict);
  if (reason.code === "severity" && params.severity) params.severity = tk("severity", params.severity);
  return t(key, params);
}

export const reasonsText = (pretriage) => (pretriage ? pretriage.reasons.map(reasonText).join("\n") : "");

/** Chip of the first sieve: the disposition; the reasons are its tooltip, the score is shown next to it. */
export function dispositionChip(pretriage, disposition) {
  const value = disposition || (pretriage && pretriage.disposition) || "to_triage";
  const [tone, glyph] = DISPOSITION_LOOK[value] || ["grey", "dots"];
  const node = ui.tag(tk("alerts.disposition", value), tone, glyph);
  node.title = [tk("alerts.disposition_hint", value), reasonsText(pretriage)].filter(Boolean).join("\n");
  node.dataset.disposition = value;
  return node;
}

export function scoreMark(score) {
  return h("span", { class: "mono faint", title: t("alerts.score_title") }, String(score ?? 0));
}

/** Incident segments of the screen. */
export const SEGMENTS = ["to_triage", "sieved", "triaged", "all"];

/** Reasons in ``skipped`` of an alert_triage result, in the order a human cares about. */
export const SKIP_REASONS = ["day_budget", "run_budget", "severity", "kind"];

export const skipText = (reason) => (SKIP_REASONS.includes(reason) ? tk("alerts.skip", reason) : reason);

export const kindLabel = (kind) => tk("alerts.kind", kind);

export const severityRank = (value) => {
  const index = SEVERITY_RANK.indexOf(value);
  return index < 0 ? SEVERITY_RANK.length : index;
};
