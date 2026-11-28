// Operation dashboard: where the operation stands, what it found, what it cannot see, and
// what waits for a human decision.

import * as api from "../api.js";
import * as archive from "../archive.js";
import { inQueue } from "../alerts.js";
import { emit } from "../bus.js";
import { h, icon } from "../dom.js";
import { fmt, t, tk } from "../i18n.js";
import { baselineDialog, discoveryButton } from "../jobs.js";
import * as next from "../next.js";
import { nodeText } from "../parts.js";
import { reviewBadge } from "../review.js";
import { windowText } from "../scope.js";
import * as ui from "../ui.js";
import { scopeDialog } from "../wizard.js";

const VERDICT_TONE = { supported: "red", inconclusive: "amber", refuted: "green", testing: "blue", open: "grey" };
const VERDICT_ICON = { supported: "diamond", inconclusive: "half", refuted: "circle", testing: "dots", open: "dots" };
const SEV_TONE = { critical: "red", high: "red", medium: "amber", low: "blue", info: "grey" };
const sum = (bucket) => Object.values(bucket || {}).reduce((a, b) => a + b, 0);

function phasePanel(ctx, base) {
  return ui.loader(() => api.get(`${base}/status`), (status) => {
    const at = status.phases.findIndex((p) => p.key === status.phase);
    const items = status.checklist.filter((i) => i.phase === status.phase);
    return ui.panel(t("dash.phase"), [
      h("div", { class: "steps", role: "list" }, status.phases.map((p, i) => h("div", { class: ["step", i < at ? "done" : i === at ? "current" : ""], role: "listitem", "aria-current": i === at ? "step" : null }, `${i + 1}. ${p.title}`))),
      items.length ? h("ul", { class: "list", style: { "margin-top": "8px" } }, items.map((item) =>
        h("li", {}, h("span", { class: item.done ? "fg-green" : "fg-grey" }, icon(item.done ? "check" : "clock", item.done ? t("state.done") : t("state.todo"))), h("div", { class: "grow" }, item.text, item.detail ? h("div", { class: "faint wrap" }, item.detail) : null)))) : null,
    ]);
  }, { lines: 3 });
}

const ASSESSMENT_TONE = { malicious: "red", explained: "blue", unassessed: "grey" };
const ASSESSMENT_ICON = { malicious: "diamond", explained: "check", unassessed: "half" };

/** ADR-023: how the supported hypotheses split by assessment; nothing when the API sends none. */
function assessmentSplit(s) {
  const a = s.assessments;
  if (!a || !Object.values(a).some((n) => n)) return null;
  return h("div", { style: { "margin-top": "8px" }, title: t("assessment.tooltip") },
    h("div", { class: "faint", style: { "margin-bottom": "4px" } }, t("dash.assessments")),
    ui.stackbar(["malicious", "explained", "unassessed"].map((v) => ({ label: tk("assessment", v), value: a[v] || 0, tone: ASSESSMENT_TONE[v], icon: ASSESSMENT_ICON[v] })), ""));
}

function resultsPanel(ctx, s) {
  const gapParts = Object.entries(s.gaps).sort((a, b) => b[1] - a[1]).map(([kind, value]) => ({ label: tk("gap", kind), value, tone: "violet", icon: ui.gapIcon(kind) }));
  return ui.panel(t("dash.results"), [
    h("div", { class: "stats", style: { "margin-bottom": "16px" } },
      ui.stat(t("nav.missions"), fmt.num(sum(s.missions)), { href: ctx.href("missions") }),
      ui.stat(t("dash.hypotheses"), fmt.num(sum(s.hypotheses))),
      ui.stat(t("dash.findings"), fmt.num(sum(s.findings)), { tone: sum(s.findings) ? "red" : null }),
      s.incidents ? ui.stat(t("dash.incidents"), fmt.num(s.incidents.total), { tone: s.incidents.total ? "red" : null, href: ctx.href("missions", { tab: "findings" }), title: t("dash.incidents_title", { n: fmt.num(s.incidents.unreviewed) }) }) : null,
      ui.stat(t("dash.gaps"), fmt.num(sum(s.gaps)), { tone: sum(s.gaps) ? "violet" : null }),
      ui.stat(t("dash.leads_open"), fmt.num(s.leads.open || 0)),
      ui.stat(t("dash.detections"), fmt.num(sum(s.detections)), { href: ctx.href("detections") })),
    h("div", { class: "grid" },
      h("div", { class: "span-4" }, h("h3", { class: "title", style: { "margin-bottom": "6px" } }, t("dash.by_verdict")), ui.stackbar(ui.VERDICT_ORDER.map((v) => ({ label: tk("verdict", v), value: s.hypotheses[v] || 0, tone: VERDICT_TONE[v], icon: VERDICT_ICON[v] })), t("dash.no_hypotheses")),
        assessmentSplit(s)),
      h("div", { class: "span-4" }, h("h3", { class: "title", style: { "margin-bottom": "6px" } }, t("dash.by_severity")), ui.stackbar(ui.SEVERITY_ORDER.map((v) => ({ label: tk("severity", v), value: s.findings[v] || 0, tone: SEV_TONE[v], icon: "finding" })), t("dash.no_findings")),
        s.incidents && s.incidents.total ? h("div", { style: { "margin-top": "8px" } }, h("div", { class: "faint", style: { "margin-bottom": "4px" } }, t("dash.incidents_by_severity")),
          ui.stackbar(ui.SEVERITY_ORDER.map((v) => ({ label: tk("severity", v), value: s.incidents.by_severity[v] || 0, tone: SEV_TONE[v], icon: "finding" })), "")) : null),
      h("div", { class: "span-4" }, h("h3", { class: "title", style: { "margin-bottom": "6px" } }, t("dash.by_gap")), ui.stackbar(gapParts, t("dash.no_gaps")))),
  ]);
}

/** One line about the alert queue; nothing at all while the operation has no alert groups. */
function alertsStrip(ctx, base) {
  return ui.loader(() => api.get(`${base}/alerts?limit=1000`).catch(() => []), (groups) => {
    const queue = groups.filter(inQueue);
    if (!queue.length) return null;
    const fresh = queue.filter((g) => g.state === "new").length;
    const real = queue.filter((g) => g.verdict === "true_positive").length;
    const explained = queue.filter((g) => g.verdict === "explained").length;
    return ui.note([t("dash.alerts", { new: fmt.num(fresh), real: fmt.num(real) }), explained ? ` ${t("dash.alerts_explained", { n: fmt.num(explained) })}` : "", " ", h("a", { href: ctx.href("alerts", real && !fresh ? { v: "true_positive" } : fresh ? { st: "new" } : {}) }, t("dash.alerts_open"))], fresh || real ? "amber" : "", "alerts");
  }, { lines: 1 });
}

function actionsPanel(ctx, base, s) {
  const pending = s.actions.pending || 0;
  const body = !pending
    ? h("div", { class: "muted" }, t("dash.no_pending"))
    : ui.loader(() => api.get(`${base}/actions`), (actions) => h("ul", { class: "list" }, actions.filter((a) => a.status === "pending").slice(0, 6).map((a) =>
        h("li", {}, h("span", { class: "fg-amber" }, icon("clock")), h("div", { class: "grow" }, h("a", { href: ctx.href("actions", { a: a.id }) }, a.summary), h("div", { class: "row faint" }, h("span", { class: "mono" }, a.kind), ui.actor(a.requested_by), ui.time(a.requested_at)))))), { lines: 2 });
  return ui.panel(t("dash.pending"), [body, h("div", { class: "faint", style: { "margin-top": "8px" } }, t("dash.gate_note"))],
    h("a", { href: ctx.href("actions") }, t("dash.all_actions", { n: sum(s.actions) })), { class: pending ? "attention" : "" });
}

function scopePanel(ctx) {
  const scope = ctx.op.scope;
  return ui.loader(() => api.get("/api/environments", 300), (envs) => {
    const env = envs.find((e) => e.name === ctx.op.environment);
    const patterns = (name, primary) => (primary ? scope.index_patterns : (scope.sources || {})[name]) || [];
    const sources = env ? env.sources : [{ name: t("scope.primary"), kind: "?", primary: true, network: false }];
    return ui.panel(t("dash.scope"), [
      ui.kv([
        [t("scope.environment"), h("span", { class: "mono" }, ctx.op.environment)],
        [t("scope.window"), scope.window_days
          ? h("span", { class: "col", style: { gap: "2px" } }, h("span", {}, windowText(scope)), h("span", { class: "mono faint" }, `${fmt.dt(scope.time_from)} → ${fmt.dt(scope.time_to)}`))
          : h("span", { class: "mono" }, windowText(scope))],
        [t("scope.actions"), scope.allowed_actions && scope.allowed_actions.length ? h("span", { class: "row wrapping" }, scope.allowed_actions.map((a) => h("span", { class: "chip mono" }, a))) : h("span", { class: "muted" }, t("scope.read_only"))],
        [t("scope.limits"), h("span", { class: "mono muted" }, t("scope.limits_text", { rows: fmt.num(scope.limits.max_rows), timeout: scope.limits.timeout_s, intent: scope.limits.max_queries_per_intent, mission: scope.limits.max_queries_per_mission }))],
      ]),
      h("ul", { class: "list", style: { "margin-top": "12px" }, "aria-label": t("scope.patterns") }, sources.map((src) => {
        const list = patterns(src.name, src.primary);
        return h("li", {}, h("div", { class: "grow col", style: { gap: "4px" } },
          h("div", { class: "row wrapping" }, h("span", { class: "mono" }, src.name), src.primary ? ui.tag(t("scope.primary_tag"), "accent") : null, h("span", { class: "chip" }, src.kind), src.network ? h("span", { class: "chip", title: t("scope.network_title") }, "Arkime") : null),
          list.length ? h("div", { class: "row wrapping", style: { gap: "4px" } }, list.map((p) => h("span", { class: "chip mono" }, p))) : h("span", { class: "muted" }, t("scope.out_of_scope"))));
      })),
    ], ui.gated(ctx, "lead", ui.button(t("scope.change"), { glyph: "field", onclick: () => scopeDialog(ctx) })));
  }, { lines: 4 });
}

function historyEntry(row) {
  const d = row.detail || {};
  const chips = (items, tone) => (items && items.length ? items.map((item) => h("span", { class: `chip mono fg-${tone}` }, item)) : []);
  return h("li", { class: "top" },
    h("div", { class: "grow col", style: { gap: "4px" } },
      h("div", { class: "row wrapping" }, h("strong", {}, tk("scope.h", row.action === "operation.create" ? "create" : "change")), ui.actor(row.actor), ui.time(row.ts, "dt")),
      d.reason ? h("div", { class: "prose wrap" }, d.reason) : null,
      h("div", { class: "row wrapping", style: { gap: "4px" } },
        chips(d.added, "amber").map((c) => { c.prepend("+ "); return c; }),
        chips(d.removed, "green").map((c) => { c.prepend("− "); return c; }),
        chips(d.actions_added, "amber").map((c) => { c.prepend(`${t("scope.actions")}: + `); return c; }),
        chips(d.actions_removed, "green").map((c) => { c.prepend(`${t("scope.actions")}: − `); return c; })),
      d.window && d.window[0] !== d.window[1] ? h("div", { class: "row wrapping faint" }, t("scope.window"), h("span", { class: "mono" }, d.window[0]), h("span", { "aria-hidden": "true" }, "→"), h("span", { class: "mono" }, d.window[1])) : null));
}

function scopeHistoryPanel(base) {
  return ui.loader(() => api.get(`${base}/scope-history`, 0), (rows) =>
    ui.panel(t("scope.history"), rows.length ? h("ul", { class: "list scope-history" }, rows.map(historyEntry)) : h("div", { class: "muted" }, t("scope.history_empty"))), { lines: 3 });
}

function unknown(value) {
  return !value || value === "unknown" ? h("span", { class: "fg-violet", title: t("env.unknown_title") }, t("env.unknown")) : tk("sensorval", value);
}

function visibilityPanel(ctx, base) {
  return ui.loader(() => Promise.all([api.get(`${base}/environment`, 60), api.get(`${base}/inventory`, 60)]), ([env, inventory]) => {
    const sensors = env.nodes.filter((n) => n.kind === "sensor");
    const clusters = env.nodes.filter((n) => n.kind === "remote_cluster");
    const blindSensors = sensors.filter((n) => n.props.direction === "unknown").length;
    return ui.panel(t("dash.visibility"), [
      !sensors.length && !clusters.length && !inventory.sources.length ? ui.empty(t("env.no_discovery"), t("env.no_discovery_detail"), { compact: true, icon: "environment", action: discoveryButton(ctx, { kind: "primary" }) }) : null,
      blindSensors ? ui.note(t("dash.blind_sensors", { n: blindSensors }), "violet", "eyeoff") : null,
      sensors.length ? h("div", { class: "table-wrap", style: { "margin-top": "8px" } }, h("table", { class: "data" },
        h("thead", {}, h("tr", {}, [t("env.sensor"), t("env.cluster"), t("env.direction"), t("env.tls")].map((label) => h("th", { scope: "col" }, label)))),
        h("tbody", {}, sensors.map((n) => h("tr", {},
          h("td", {}, h("span", { class: "row" }, icon("sensor"), h("span", { class: "mono trunc" }, n.props.name), h("span", { class: "chip" }, n.props.sensor_kind))),
          h("td", { class: "fit mono" }, [n.props.source, n.props.cluster].filter(Boolean).join("/") || t("env.local")),
          h("td", { class: "fit" }, unknown(n.props.direction)),
          h("td", { class: "fit" }, unknown(n.props.tls_visibility))))))) : null,
      clusters.length ? h("div", { class: "row wrapping", style: { "margin-top": "8px" } }, h("span", { class: "faint" }, t("env.clusters")), clusters.map((n) =>
        h("span", { class: "row" }, h("span", { class: "chip mono" }, icon("cluster"), [n.props.source, n.props.alias].filter(Boolean).join("/")),
          n.props.connected ? ui.tag(t("env.connected"), "green", "check") : ui.blind(t("env.disconnected")),
          n.props.esql === "blocked" ? ui.tag(t("env.esql_blocked"), "amber", "blocked") : null))) : null,
      inventory.sources.length ? h("div", { style: { "margin-top": "12px" } },
        h("h3", { class: "title", style: { "margin-bottom": "6px" } }, t("env.host_coverage")),
        h("ul", { class: "list" }, inventory.sources.map((src) => h("li", { style: { "align-items": "center" } },
          h("span", { class: "mono grow trunc" }, src.dataset),
          src.inventoried === null ? ui.blind(t("env.inventory_unknown", { n: src.reporting }))
            : [ui.meter(src.inventoried ? src.covered / src.inventoried : 0, src.missing.length ? "violet" : "green"), h("span", { class: "mono" }, `${src.covered}/${src.inventoried}`),
               src.missing.length ? h("span", { class: "badge tone-violet", title: src.missing.join(", ") }, icon("eyeoff"), t("env.missing_n", { n: src.missing.length })) : ui.tag(t("env.full"), "green", "check")])))) : null,
    ], h("a", { href: ctx.href("environment") }, t("dash.open_environment")));
  }, { lines: 5 });
}

function ledgerPanel(ctx, s) {
  const rejected = Object.entries(s.ledger).filter(([k]) => k.startsWith("rejected"));
  return ui.panel(t("dash.queries"), [
    ui.stackbar([
      { label: tk("qstatus", "ok"), value: s.ledger.ok || 0, tone: "green", icon: "check", href: ctx.href("ledger", { status: "ok" }) },
      ...rejected.map(([k, v]) => ({ label: tk("qstatus", k), value: v, tone: "amber", icon: "blocked", href: ctx.href("ledger", { status: k }) })),
      { label: tk("qstatus", "error"), value: s.ledger.error || 0, tone: "red", icon: "cross", href: ctx.href("ledger", { status: "error" }) },
    ], t("dash.no_queries")),
    s.ledger_incomplete ? h("div", { style: { "margin-top": "8px" } }, ui.note([t("dash.incomplete", { n: s.ledger_incomplete }), " ", h("a", { href: ctx.href("ledger", { incomplete: 1 }) }, t("action.show"))], "violet", "eyeoff")) : null,
    h("div", { class: "faint mono", style: { "margin-top": "8px" } }, t("dash.tokens", { prompt: fmt.compact(s.tokens.prompt), completion: fmt.compact(s.tokens.completion), cached: fmt.compact(s.tokens.cached || 0) })),
  ], h("a", { href: ctx.href("ledger") }, t("nav.ledger")));
}

function describe(event) {
  const p = event.payload || {};
  return p.statement || p.title || p.description || p.text || p.outcome || p.summary || p.reason || "";
}

function eventsPanel(ctx, base) {
  return ui.loader(() => Promise.all([api.get(`${base}/events?limit=40`, 4), api.get(`${base}/missions`)]), ([events, missions]) => {
    const titles = Object.fromEntries(missions.map((m) => [m.id, m.title]));
    return ui.panel(t("dash.events"), !events.length ? h("div", { class: "muted" }, t("dash.no_events")) : h("ul", { class: "list feed", "aria-live": "polite" }, events.map((e) => {
      const verdict = e.payload && e.payload.verdict;
      return h("li", {}, h("span", { class: "mono faint" }, fmt.short(e.ts)), h("span", { class: "chip mono" }, e.kind),
        h("div", { class: "grow" }, verdict ? [ui.badge("verdict", verdict), " "] : null, h("span", { class: "feed-text" }, describe(e)),
          e.mission_id ? h("div", {}, h("a", { class: "faint", href: ctx.hrefMission(e.mission_id) }, titles[e.mission_id] || "")) : null));
    })));
  }, { lines: 6 });
}

function topFindings(ctx, base) {
  return ui.loader(() => Promise.all([api.get(`${base}/hunt-nodes?kind=finding&limit=200`), api.get(`${base}/missions`)]), ([nodes, missions]) => {
    const titles = Object.fromEntries(missions.map((m) => [m.id, m.title]));
    const rows = [...nodes].sort((a, b) => ui.SEVERITY_ORDER.indexOf(a.props.severity) - ui.SEVERITY_ORDER.indexOf(b.props.severity)).slice(0, 8);
    return ui.panel(t("dash.top_findings"), !rows.length ? h("div", { class: "muted" }, t("dash.no_findings")) : h("ul", { class: "list" }, rows.map((n) =>
      h("li", {}, h("span", { style: { width: "92px", flex: "none" } }, ui.severity(n.props.severity)),
        h("div", { class: "grow" }, h("a", { href: ctx.hrefMission(n.mission_id, { n: n.ref }) }, nodeText(n)),
          h("div", { class: "row wrapping faint" }, reviewBadge(n.review), h("span", { class: "trunc" }, titles[n.mission_id] || ""), n.props.technique_ids.map((id) => ui.technique(id, ctx.op.name))))))));
  }, { lines: 5 });
}

export function view(ctx) {
  const base = `/api/operations/${ctx.op.id}`;
  ctx.poll(`dash:${ctx.op.id}`, 5, async () => {
    try {
      const latest = await api.get(`${base}/events?limit=1`, 0);
      const seen = Number(sessionStorage.getItem(`ogar-ev-${ctx.op.id}`) || 0);
      const top = latest.length ? latest[0].id : 0;
      if (top !== seen) {
        sessionStorage.setItem(`ogar-ev-${ctx.op.id}`, String(top));
        if (seen) emit("refresh", base);
      }
    } catch { /* the offline banner covers this */ }
  });
  const op = ctx.op;
  return [
    ui.viewHead({
      title: op.name, classification: op.classification,
      kicker: [h("span", {}, t("nav.dashboard")), ui.tag(tk("phase", op.phase), "blue"), archive.badge(op), h("span", { class: "chip" }, icon("environment"), op.environment), op.team ? h("span", { class: "chip" }, icon("user"), op.team) : null],
      actions: [
        ui.gated(ctx, "analyst", ui.button(t("jobs.baseline_run"), { glyph: "play", onclick: () => baselineDialog(ctx) })),
        ui.linkButton(t("nav.missions"), ctx.href("missions"), { glyph: "missions" }),
        archive.menuLater(ctx, op),
      ],
    }),
    h("div", { class: "grid" },
      h("div", { class: "span-12" }, ui.loader(() => next.load(base), (data) => next.panel(ctx, data), { lines: 4 })),
      h("div", { class: "span-12" }, alertsStrip(ctx, base)),
      ui.loader(() => api.get(`${base}/summary`), (s) => h("div", { class: "grid" },
        h("div", { class: "span-8" }, resultsPanel(ctx, s)),
        h("div", { class: "span-4" }, actionsPanel(ctx, base, s)),
        h("div", { class: "span-6" }, topFindings(ctx, base)),
        h("div", { class: "span-6" }, ledgerPanel(ctx, s))), { class: "span-12", lines: 6 }),
      h("div", { class: "span-6" }, scopePanel(ctx)),
      h("div", { class: "span-6" }, visibilityPanel(ctx, base)),
      h("div", { class: "span-12" }, phasePanel(ctx, base)),
      h("div", { class: "span-12" }, scopeHistoryPanel(base)),
      h("div", { class: "span-12" }, eventsPanel(ctx, base))),
  ];
}
