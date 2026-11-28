// Mission: the hunt graph as a reading order. Verdict -> reason -> observation -> ledger row
// -> evidence, with telemetry gaps shown next to the verdict they limit.

import * as api from "../api.js";
import { emit } from "../bus.js";
import { h, icon } from "../dom.js";
import { huntGraph } from "../graph.js";
import { groupFindings, incidentBadge, incidentBlock, ratedInIncident, traceBadge, traceBlock } from "../incidents.js";
import { missionTabHint } from "../help.js";
import { fmt, t, tk, tn } from "../i18n.js";
import { detectionDialog } from "../jobs.js";
import { markdown } from "../md.js";
import { ledgerDetail, ledgerDrawer, ledgerTable, nodeIcon, nodeText, short, traceList } from "../parts.js";
import { reviewBadge, reviewBlock, reviewDialog } from "../review.js";
import * as ui from "../ui.js";

const TABS = ["hunt", "graph", "ledger", "trace", "report", "chat"];
const TAB_ICON = { hunt: "tree", graph: "graph", ledger: "ledger", trace: "trace", report: "reports", chat: "chat" };
const liveEvents = new Map(); // mission id -> recent events (newest first)
const liveMissions = new Set(); // missions known to be running: subscribe before data arrives

// ---------------------------------------------------------------- model

function model(snapshot, ledger) {
  const byId = new Map(snapshot.nodes.map((n) => [n.id, n]));
  const byRef = new Map(snapshot.nodes.map((n) => [n.ref, n]));
  const of = (kind) => snapshot.nodes.filter((n) => n.kind === kind);
  const children = new Map();
  for (const e of snapshot.edges) {
    if (e.kind !== "spawns" && e.kind !== "yields") continue;
    if (!children.has(e.src)) children.set(e.src, []);
    const child = byId.get(e.dst);
    if (child) children.get(e.src).push(child);
  }
  const ledgerById = new Map(ledger.map((r) => [r.id, r]));
  const ledgerByRef = new Map(ledger.map((r) => [r.ref, r]));
  const m = {
    snapshot, mission: snapshot.mission, byId, byRef, of, ledger,
    kids: (node) => children.get(node.id) || [],
    ledgerOf: (obs) => ledgerById.get(obs.props.ledger_id) || ledgerByRef.get(short(obs.props.ledger_id)) || null,
    gapsOf: (hyp) => of("gap").filter((g) => g.props.hypothesis_id === hyp.id),
    anchorsOf: (node) => snapshot.anchors.filter((a) => a.src === node.id),
    hypothesisOf(node) {
      const p = node.props;
      if (p.hypothesis_id) return byId.get(p.hypothesis_id) || null;
      if (node.kind === "intent") { const e = snapshot.edges.find((x) => x.kind === "spawns" && x.dst === node.id); return e ? byId.get(e.src) : null; }
      if (node.kind === "observation") { const intent = m.intentOf(node); return intent ? m.hypothesisOf(intent) : null; }
      return null;
    },
    intentOf(obs) {
      if (obs.props.intent_id && byId.get(obs.props.intent_id)) return byId.get(obs.props.intent_id);
      const e = snapshot.edges.find((x) => x.kind === "yields" && x.dst === obs.id);
      return e ? byId.get(e.src) : null;
    },
  };
  return m;
}

// ---------------------------------------------------------------- small pieces

function nodeLink(ctx, node, label) {
  return h("a", { href: ctx.hrefWith({ n: node.ref }), class: "wrap" }, label || nodeText(node));
}

/** Accessible name of a clickable node card: what it is, its ref and the start of its text. */
function navLabel(node) {
  const p = node.props || {};
  const text = String(p.statement || p.title || p.description || p.text || "").slice(0, 120);
  return `${tk("kind", node.kind)} ${node.ref}${text ? `: ${text}` : ""}`;
}

function navAttrs(ctx, node, selected) {
  return {
    tabindex: "-1", role: "button", "aria-label": navLabel(node), "aria-selected": selected === node.ref ? "true" : null,
    dataset: { navItem: "1", fkey: `n-${node.ref}` },
    onclick: (event) => { if (!event.target.closest("a,button,input,textarea,summary")) ctx.setQuery({ n: node.ref }); },
  };
}

function techniques(ctx, ids) {
  return (ids || []).map((id) => ui.technique(id, ctx.op.name));
}

function clamp(text, lines = 2) {
  return h("span", { class: "clamp", style: { "--lines": String(lines) } }, text);
}

function evidenceChip(row) {
  if (!row) return ui.tag(t("mission.no_ledger"), "amber", "warning");
  return h("span", { class: "row mono faint", style: { gap: "6px" } },
    row.incomplete_clusters && row.incomplete_clusters.length ? h("span", { class: "fg-violet", title: t("ledger.incomplete_title") }, icon("eyeoff", t("ledger.incomplete"))) : null,
    row.warnings && row.warnings.length ? h("span", { class: "fg-amber", title: row.rows_may_be_missing ? t("ledger.rows_dropped_title") : t("ledger.warnings_title") }, icon("warning", t("ledger.warnings"))) : null,
    h("span", { title: t("ledger.col.hits") }, row.hit_count === null ? "–" : `${fmt.num(row.hit_count)} ${t("mission.rows")}`),
    h("span", { title: t("evidence.title") }, row.evidence_ref ? row.evidence_ref.slice(0, 8) : "–"));
}

// ---------------------------------------------------------------- hunt tab

function observationItem(ctx, m, obs, selected) {
  return h("li", { class: ["obs", `stance-${obs.props.stance}`], ...navAttrs(ctx, obs, selected) },
    h("span", { class: "obs-stance" }, ui.badge("stance", obs.props.stance)),
    h("div", { class: "grow" }, clamp(obs.props.text, 3)),
    h("div", { class: "obs-meta" }, h("span", { class: "mono faint" }, obs.ref), evidenceChip(m.ledgerOf(obs)),
      (obs.props.net_session_refs || []).length ? h("span", { class: "chip", title: t("mission.sessions_title") }, "PCAP ", String(obs.props.net_session_refs.length)) : null));
}

function intentBlock(ctx, m, intent, selected) {
  const observations = m.kids(intent);
  return h("div", { class: "intent" },
    h("div", { class: "intent-head", ...navAttrs(ctx, intent, selected) },
      icon("intent"), ui.badge("intent", intent.props.status), h("span", { class: "chip" }, tk("profile", intent.props.profile)), h("span", { class: "mono faint" }, intent.ref),
      h("div", { class: "grow muted" }, clamp(intent.props.description, 2))),
    observations.length
      ? h("ul", { class: "obs-list" }, observations.map((obs) => observationItem(ctx, m, obs, selected)))
      : h("div", { class: "faint obs-none" }, intent.props.status === "done" || intent.props.status === "failed" ? t("mission.no_observations") : t("mission.intent_running")));
}

const ASSESSMENT_LOOK = { malicious: ["red", "diamond"], explained: ["blue", "check"], unassessed: ["grey", "half"] };

/** Second axis of ADR-023: shown only for a supported hypothesis (the server sends null otherwise). */
function assessmentBadge(hyp) {
  const value = hyp.assessment;
  if (!value || !ASSESSMENT_LOOK[value]) return null;
  const [tone, glyph] = ASSESSMENT_LOOK[value];
  const node = ui.tag(tk("assessment", value), tone, glyph);
  node.title = `${t("assessment.tooltip")} ${tk("assessment.hint", value)}`;
  node.dataset.assessment = value;
  return node;
}

/** Fact refs that explain a hypothesis or finding, as links to the knowledge screen. */
const explainedByLinks = (ctx, refs) => h("span", { class: "row wrapping", style: { gap: "4px" } }, refs.map((f) => ui.chip(f, { class: "mono", href: ctx.href("knowledge", { fact: f }), title: t("assessment.open_fact") })));

function hypothesisCard(ctx, m, hyp, selected) {
  const p = hyp.props;
  const gaps = m.gapsOf(hyp);
  const intents = m.kids(hyp);
  // analyst facts pinned to this hypothesis' findings: a label for the reader, never a verdict
  const mine = m.of("finding").filter((f) => f.props.hypothesis_id === hyp.id);
  const withFacts = mine.filter((f) => (f.props.context_facts || []).length);
  const known = p.status === "supported" && withFacts.length
    ? h("span", { class: "badge tone-amber", title: t(withFacts.length === mine.length ? "mission.known_context_all" : "mission.known_context_some") }, icon("knowledge"), t("mission.known_context"))
    : null;
  return h("article", { class: ["hyp", `verdict-${p.status}`], "aria-label": `${tk("kind", "hypothesis")} ${hyp.ref}` },
    h("header", { class: "hyp-head", ...navAttrs(ctx, hyp, selected) },
      h("div", { class: "row wrapping" }, ui.badge("verdict", p.status), assessmentBadge(hyp), h("span", { class: "mono faint" }, hyp.ref), techniques(ctx, p.technique_ids),
        gaps.length ? h("span", { class: "badge tone-violet", title: t("mission.gaps_limit") }, icon("eyeoff"), tn("n.gaps", gaps.length)) : null,
        known,
        h("span", { class: "spacer" }), ui.actor(hyp.created_by)),
      h("p", { class: "hyp-statement" }, p.statement)),
    p.conclusion_reason ? h("div", { class: "hyp-reason" }, h("h4", {}, t("mission.reason")), h("p", { class: "wrap" }, p.conclusion_reason)) : null,
    hyp.assessment === "explained" && (hyp.explained_by || []).length
      ? h("div", { class: "hyp-reason row wrapping" }, h("span", { class: "faint" }, t("assessment.explained_by")), explainedByLinks(ctx, hyp.explained_by)) : null,
    gaps.length ? h("ul", { class: "hyp-gaps" }, gaps.map((gap) =>
      h("li", { class: "gapline", ...navAttrs(ctx, gap, selected) }, ui.gapBadge(gap.props.missing),
        h("div", { class: "grow" }, gap.props.subject ? h("span", { class: "mono" }, gap.props.subject, " — ") : null, clamp(gap.props.description, 2))))) : null,
    intents.length ? intents.map((intent) => intentBlock(ctx, m, intent, selected))
      : h("div", { class: "faint obs-none" }, p.status === "open" || p.status === "testing" ? t("mission.no_intents_yet") : t("mission.no_intents")));
}

/** OGAR's own emulation runs inside the finding's window on its hosts (context, never a verdict). */
function emulationBadge(finding) {
  const runs = finding.emulation_context || [];
  if (!runs.length) return null;
  const node = ui.tag(t("finding.emulation_badge"), "amber", "warning");
  node.title = t("finding.emulation_badge_title", { n: runs.length });
  return node;
}

function emulationContext(ctx, finding) {
  const runs = finding.emulation_context || [];
  if (!runs.length) return null;
  return ui.note([
    h("strong", {}, t("finding.emulation_title", { n: runs.length })), " ", t("finding.emulation_note"),
    h("ul", { class: "list", style: { "margin-top": "6px" } }, runs.map((run) => h("li", {}, h("div", { class: "grow col", style: { gap: "2px" } },
      h("div", { class: "row wrapping" }, run.host ? h("span", { class: "chip mono" }, icon("host"), run.host) : null, run.technique_id ? ui.technique(run.technique_id, ctx.op.name) : null, h("span", { class: "wrap" }, run.test_name || "–")),
      h("div", { class: "faint mono" }, `${fmt.dt(run.started_at)} → ${fmt.time(run.finished_at)}`),
      h("div", { class: "row wrapping faint" }, run.operation ? h("span", {}, t("finding.emulation_operation", { name: run.operation })) : null,
        run.action_id ? h("a", { href: ctx.href("actions", { a: run.action_id }) }, t("detections.em.action")) : null,
        (run.kept_artifacts || []).length ? h("span", { title: run.kept_artifacts.join(", ") }, t("finding.emulation_kept", { n: run.kept_artifacts.length })) : null))))),
  ], "amber", "warning");
}

function findingCard(ctx, m, finding, selected) {
  const p = finding.props;
  return h("li", { class: "finding", dataset: { sev: p.severity }, ...navAttrs(ctx, finding, selected) },
    h("div", { class: "row wrapping" }, ui.severity(p.severity), reviewBadge(finding.review) || ratedInIncident(finding), emulationBadge(finding), traceBadge(finding), incidentBadge(finding),
      (finding.explained_by || []).length ? ui.tag(t("finding.explained_by", { refs: finding.explained_by.join(", ") }), "blue", "check") : null,
      h("span", { class: "mono faint" }, finding.ref), h("span", { class: "spacer" }), h("span", { class: "faint" }, tn("n.observations", (p.observation_ids || []).length))),
    h("strong", { class: "wrap" }, p.title),
    h("div", { class: "row wrapping" }, techniques(ctx, p.technique_ids), (p.entities || []).slice(0, 6).map((e) => h("span", { class: "chip mono" }, e)), (p.entities || []).length > 6 ? h("span", { class: "faint" }, `+${p.entities.length - 6}`) : null));
}

/** The mission's findings; "group by incident" (OFF here) folds findings of one incident under the first. */
function findingList(ctx, m, findings, selected) {
  const grouped = ctx.q.grp === "1";
  const toggle = ui.check(t("findings.group"), { checked: grouped, title: t("findings.group_title"), onchange: (event) => ctx.setQuery({ grp: event.target.checked ? "1" : null }) });
  const head = h("div", { style: { "margin-bottom": "6px" } }, toggle);
  if (!grouped) return [head, h("ul", { class: "findings" }, findings.map((f) => findingCard(ctx, m, f, selected)))];
  return [head, h("ul", { class: "findings" }, groupFindings(findings).map((g) => {
    const [first, ...rest] = g.items;
    if (!rest.length) return findingCard(ctx, m, first, selected);
    return h("li", { class: "incident" }, h("ul", { class: "findings" }, findingCard(ctx, m, first, selected)),
      h("details", {}, h("summary", { class: "faint" }, t("incident.more", { n: rest.length })), h("ul", { class: "findings" }, rest.map((f) => findingCard(ctx, m, f, selected)))));
  }))];
}

async function triage(ctx, m, lead, status) {
  try {
    await api.post(`/api/missions/${m.mission.id}/leads/${lead.ref}`, { status });
    ui.toast(t("mission.lead_saved"));
    ctx.refresh(`/api/missions/${m.mission.id}`);
  } catch (error) {
    ui.toast(error.detail || error.message, "error");
  }
}

function leadItem(ctx, m, lead, selected) {
  const p = lead.props;
  return h("li", { ...navAttrs(ctx, lead, selected) },
    ui.badge("lead", p.status),
    h("div", { class: "grow" }, clamp(p.text, 3), p.assignee ? h("div", { class: "faint" }, icon("user"), " ", p.assignee) : null),
    p.status === "open" ? h("div", { class: "row" },
      ui.gated(ctx, "analyst", ui.button(t("mission.lead_accept"), { class: "small", onclick: () => triage(ctx, m, lead, "accepted") })),
      ui.gated(ctx, "analyst", ui.button(t("mission.lead_reject"), { class: "small ghost", onclick: () => triage(ctx, m, lead, "rejected") }))) : null);
}

function noteForm(ctx, m) {
  const text = h("textarea", { class: "textarea", rows: "2", maxlength: "5000", required: true, placeholder: t("mission.note_placeholder"), "aria-label": t("mission.note_add"), style: { width: "100%" }, dataset: { fkey: "note-text" } });
  const hintLabel = ui.check(t("mission.hint"), { title: t("mission.hint_title") });
  const hint = hintLabel.querySelector("input");
  const send = ui.gated(ctx, "analyst", ui.button(t("mission.note_add"), { type: "submit", class: "small" }));
  text.disabled = !ctx.can("analyst");
  return h("form", { class: "col", onsubmit: async (event) => {
    event.preventDefault();
    if (!text.value.trim()) return;
    try {
      await api.post(`/api/missions/${m.mission.id}/notes`, { text: text.value.trim(), hint: hint.checked });
      ui.toast(hint.checked ? t("mission.hint_saved") : t("mission.note_saved"));
      ctx.refresh(`/api/missions/${m.mission.id}`);
    } catch (error) {
      ui.toast(error.detail || error.message, "error");
    }
  } }, text, h("div", { class: "row" }, hintLabel, h("span", { class: "spacer" }), send));
}

function sidePanel(title, n, body, tone) {
  return h("section", { class: "panel side" }, h("div", { class: "section-head" }, h("h2", { class: tone ? `fg-${tone}` : "" }, title), n !== null ? ui.count(n) : null), body);
}

function huntTab(ctx, m) {
  const selected = ctx.q.n;
  const hyps = m.of("hypothesis");
  const findings = [...m.of("finding")].sort((a, b) => ui.SEVERITY_ORDER.indexOf(a.props.severity) - ui.SEVERITY_ORDER.indexOf(b.props.severity));
  const gaps = m.of("gap");
  const leads = [...m.of("lead")].sort((a, b) => (a.props.status === "open" ? 0 : 1) - (b.props.status === "open" ? 0 : 1));
  const notes = m.of("note");
  const todos = m.snapshot.todos;
  const events = liveEvents.get(m.mission.id) || [];
  const orphanGaps = gaps.filter((g) => !g.props.hypothesis_id || !m.byId.get(g.props.hypothesis_id));
  const leadLimit = ctx.q.leads === "all" ? leads.length : 8;
  return h("div", { class: "hunt" },
    h("div", { class: "hunt-main" },
      h("div", { class: "section-head" }, h("h2", {}, t("mission.hypotheses")), ui.count(hyps.length)),
      hyps.length ? hyps.map((hyp) => hypothesisCard(ctx, m, hyp, selected))
        : ui.empty(t("mission.no_hypotheses"), m.mission.status === "closed" ? t("mission.no_hypotheses_closed") : t("mission.no_hypotheses_running"), { icon: "diamond" })),
    h("div", { class: "hunt-side" },
      sidePanel(t("mission.findings"), findings.length, findings.length ? findingList(ctx, m, findings, selected) : h("div", { class: "muted" }, t("mission.no_findings"))),
      sidePanel(t("mission.gaps"), gaps.length, gaps.length ? [
        h("p", { class: "faint", style: { "margin-bottom": "6px" } }, t("mission.gaps_note")),
        h("ul", { class: "list" }, gaps.map((gap) => h("li", { class: "gapline", ...navAttrs(ctx, gap, selected) }, ui.gapBadge(gap.props.missing),
          h("div", { class: "grow" }, gap.props.subject ? h("div", { class: "mono trunc" }, gap.props.subject) : null, clamp(gap.props.description, 2))))),
        orphanGaps.length ? h("div", { class: "faint", style: { "margin-top": "6px" } }, t("mission.gaps_unlinked", { n: orphanGaps.length })) : null,
      ] : h("div", { class: "muted" }, t("mission.no_gaps")), "violet"),
      sidePanel(t("mission.leads"), leads.length, leads.length ? [
        h("ul", { class: "list" }, leads.slice(0, leadLimit).map((lead) => leadItem(ctx, m, lead, selected))),
        leads.length > leadLimit ? ui.button(t("action.show_all", { n: leads.length }), { class: "small ghost", onclick: () => ctx.setQuery({ leads: "all" }) }) : null,
      ] : h("div", { class: "muted" }, t("mission.no_leads"))),
      sidePanel(t("mission.notes"), notes.length, [
        notes.length ? h("ul", { class: "list", style: { "margin-bottom": "8px" } }, notes.map((note) => h("li", { ...navAttrs(ctx, note, selected) },
          note.props.hint ? ui.tag(t("mission.hint"), "blue", "arrowright") : h("span", { class: "fg-grey" }, icon("note")),
          h("div", { class: "grow" }, clamp(note.props.text, 3), h("div", { class: "row faint" }, ui.actor(note.created_by), ui.time(note.created_at)))))) : null,
        noteForm(ctx, m),
      ]),
      todos.length ? sidePanel(t("mission.plan"), todos.length, h("ul", { class: "list" }, todos.map((todo) => h("li", {}, ui.badge("todo", todo.status), h("div", { class: "grow wrap" }, todo.text))))) : null,
      events.length ? sidePanel(t("mission.events"), null, h("ul", { class: "list feed", "aria-live": "polite" }, events.slice(0, 30).map((e) =>
        h("li", {}, h("span", { class: "mono faint" }, fmt.time(e.ts)), h("span", { class: "chip mono" }, e.kind), h("div", { class: "grow feed-text" }, (e.payload && (e.payload.statement || e.payload.title || e.payload.description || e.payload.text || e.payload.outcome || e.payload.summary || e.payload.reason)) || ""))))) : null));
}

// ---------------------------------------------------------------- node drawer

function sessionRefs(refs) {
  if (!refs || !refs.length) return null;
  return h("div", {}, h("h3", { class: "title", style: { "margin-bottom": "6px" } }, t("mission.sessions")),
    h("ul", { class: "list" }, refs.map((r) => h("li", {},
      h("div", { class: "grow mono wrap" }, `${r.src_ip}:${r.src_port} → ${r.dst_ip}:${r.dst_port} ${r.protocol || ""}`,
        h("div", { class: "faint" }, [r.community_id, r.sensor || r.arkime_node, r.first_packet ? fmt.dt(r.first_packet) : null].filter(Boolean).join(" · ")),
        r.pcap_evidence_ref ? h("div", { class: "faint" }, "PCAP sha256 ", r.pcap_evidence_ref.slice(0, 16), "…") : null),
      ui.external("Arkime", r.deep_link)))));
}

/** The facts the program read from the cited result: a monospace row under the model's text. */
function dataRow(p) {
  return p.data_line ? h("div", { class: "mono faint wrap", title: t("data.hint") }, p.data_line) : null;
}

/** Warning chips for what the evidence check found in a text; the tokens are in the tooltip. */
function claimChips(p) {
  const chips = [];
  if ((p.unsupported_numbers || []).length) chips.push(h("span", { class: "chip warn", title: t("claims.unsupported_tip", { tokens: p.unsupported_numbers.join(", ") }) }, icon("warning"), t("claims.unsupported")));
  if (p.unlinked_causal_claim) chips.push(h("span", { class: "chip warn", title: t("claims.unlinked_tip") }, icon("warning"), t("claims.unlinked")));
  return chips.length ? h("div", { class: "row wrapping" }, chips) : null;
}

function drawerBody(ctx, m, node) {
  const p = node.props;
  const hyp = m.hypothesisOf(node);
  const meta = ui.kv([
    [t("node.created_by"), ui.actor(node.created_by)],
    [t("node.created_at"), ui.time(node.created_at, "dt")],
    [t("node.id"), ui.ref(node.ref, node.id)],
  ]);
  const parent = hyp && hyp.id !== node.id ? h("div", {}, h("h3", { class: "title", style: { "margin-bottom": "4px" } }, tk("kind", "hypothesis")), h("div", { class: "row top" }, ui.badge("verdict", hyp.props.status), nodeLink(ctx, hyp, hyp.props.statement))) : null;

  if (node.kind === "observation") {
    const row = m.ledgerOf(node);
    const intent = m.intentOf(node);
    return [
      h("div", { class: "row wrapping" }, ui.badge("stance", p.stance), intent ? h("span", { class: "row" }, h("span", { class: "faint" }, tk("kind", "intent")), nodeLink(ctx, intent, intent.ref)) : null),
      h("p", { class: "prose" }, p.text),
      dataRow(p),
      claimChips(p),
      sessionRefs(p.net_session_refs),
      h("div", { class: "divider" }),
      h("h3", { class: "title" }, t("mission.ledger_row", { ref: row ? row.ref : short(p.ledger_id) })),
      row ? ledgerDetail(ctx, row, { [m.mission.id]: m.mission.title }) : ui.loader(() => api.get(`/api/ledger/${p.ledger_id}`), (found) => ledgerDetail(ctx, found), { onError: () => ui.note(t("ledger.row_missing"), "amber", "warning") }),
      parent, meta,
    ];
  }
  if (node.kind === "hypothesis") {
    const gaps = m.gapsOf(node);
    const anchors = m.anchorsOf(node);
    return [
      h("div", { class: "row wrapping" }, ui.badge("verdict", p.status), assessmentBadge(node), techniques(ctx, p.technique_ids)),
      node.assessment ? ui.note([t("assessment.tooltip"), " ", tk("assessment.hint", node.assessment),
        node.assessment === "explained" && (node.explained_by || []).length ? h("div", { class: "row wrapping", style: { "margin-top": "4px" } }, h("strong", {}, t("assessment.explained_by")), explainedByLinks(ctx, node.explained_by)) : null], node.assessment === "explained" ? "blue" : "", "info") : null,
      h("p", { class: "prose" }, p.statement),
      p.conclusion_reason ? h("div", {}, h("h3", { class: "title", style: { "margin-bottom": "4px" } }, t("mission.reason")), h("p", { class: "prose" }, p.conclusion_reason), claimChips(p)) : null,
      gaps.length ? h("div", {}, h("h3", { class: "title fg-violet", style: { "margin-bottom": "4px" } }, t("mission.visibility_problems")),
        ui.note(t("mission.visibility_rule"), "violet", "eyeoff"),
        h("ul", { class: "list" }, gaps.map((g) => h("li", {}, ui.gapBadge(g.props.missing), h("div", { class: "grow" }, nodeLink(ctx, g, g.props.subject || g.ref), h("div", { class: "muted wrap" }, g.props.description)))))) : null,
      ui.kv([
        [t("hyp.data_sources"), (p.data_sources || []).length ? h("span", { class: "row wrapping" }, p.data_sources.map((d) => h("span", { class: "chip mono" }, d))) : h("span", { class: "fg-violet" }, t("hyp.no_data_sources"))],
        [t("hyp.traffic"), p.traffic ? `${tk("sensorval", p.traffic.direction)}${p.traffic.needs_decryption ? ` · ${t("hyp.needs_decryption")}` : ""}` : t("hyp.traffic_any")],
        [t("hyp.hosts"), (p.hosts || []).length ? h("span", { class: "row wrapping" }, p.hosts.map((x) => h("span", { class: "chip mono" }, x))) : t("hyp.hosts_all")],
        [t("hyp.anchors"), anchors.length ? h("span", { class: "row wrapping" }, anchors.map((a) => h("span", { class: "chip mono", title: `${a.kind} → ${a.target_kind}` }, a.target_label || a.target_kind))) : null],
        [t("hyp.intents"), String(m.kids(node).length)],
      ]),
      meta,
    ];
  }
  if (node.kind === "finding") {
    const observations = (p.observation_ids || []).map((id) => m.byId.get(id)).filter(Boolean);
    const candidates = m.of("detection_candidate").filter((c) => c.props.finding_id === node.id);
    return [
      h("div", { class: "row wrapping" }, ui.severity(p.severity), reviewBadge(node.review), techniques(ctx, p.technique_ids)),
      h("p", { class: "prose" }, p.description),
      claimChips(p),
      p.causal_link && m.byId.get(p.causal_link) ? h("div", { class: "row wrapping" }, h("span", { class: "faint" }, t("claims.link")), nodeLink(ctx, m.byId.get(p.causal_link), m.byId.get(p.causal_link).ref)) : null,
      emulationContext(ctx, node),
      traceBlock(ctx, node),
      incidentBlock(ctx, node),
      reviewBlock(node.review),
      (p.entities || []).length ? h("div", {}, h("h3", { class: "title", style: { "margin-bottom": "4px" } }, t("finding.entities")), h("div", { class: "row wrapping" }, p.entities.map((e) => ui.chip(e, { class: "mono", href: ctx.href("knowledge", { q: e }), title: t("finding.entity_knowledge") })))) : null,
      (node.explained_by || []).length ? ui.note([h("strong", {}, t("finding.explained_by", { refs: node.explained_by.join(", ") })), " ", t("finding.explained_note"), h("div", { class: "row wrapping", style: { "margin-top": "4px" } }, explainedByLinks(ctx, node.explained_by))], "blue", "check") : null,
      (p.context_facts || []).length ? ui.note([h("strong", {}, t("finding.context_facts")), " ", t("finding.context_note"), h("div", { class: "row wrapping", style: { "margin-top": "4px" } }, p.context_facts.map((f) => ui.chip(f, { class: "mono", href: ctx.href("knowledge", { fact: f }) })))], "", "knowledge") : null,
      h("div", {}, h("h3", { class: "title", style: { "margin-bottom": "4px" } }, t("finding.evidence_chain", { n: observations.length })),
        observations.length ? h("ul", { class: "list" }, observations.map((obs) => h("li", {}, ui.badge("stance", obs.props.stance), h("div", { class: "grow" }, nodeLink(ctx, obs, obs.props.text), dataRow(obs.props), h("div", {}, evidenceChip(m.ledgerOf(obs)))))))
          : ui.note(t("finding.no_observations"), "amber", "warning")),
      candidates.length ? h("div", {}, h("h3", { class: "title", style: { "margin-bottom": "4px" } }, t("finding.detections")), h("ul", { class: "list" }, candidates.map((c) => h("li", {}, h("span", { class: "chip" }, c.props.kind), h("a", { class: "grow wrap", href: ctx.href("detections", { c: c.ref }) }, c.props.title), ui.tag(tk("stage", c.props.stage), "blue"))))) : null,
      parent, meta,
    ];
  }
  if (node.kind === "gap") {
    return [
      h("div", { class: "row wrapping" }, ui.gapBadge(p.missing), techniques(ctx, p.technique_ids)),
      p.subject ? h("div", { class: "mono wrap" }, p.subject) : null,
      h("p", { class: "prose" }, p.description),
      ui.note(t("gap.meaning"), "violet", "eyeoff"),
      p.missing === "host_coverage" || p.missing === "sensor_visibility" ? ui.linkButton(t("dash.open_environment"), ctx.href("environment"), { glyph: "environment" }) : null,
      parent, meta,
    ];
  }
  if (node.kind === "intent") {
    const observations = m.kids(node);
    return [
      h("div", { class: "row wrapping" }, ui.badge("intent", p.status), h("span", { class: "chip" }, tk("profile", p.profile)), (p.anchors || []).map((a) => h("span", { class: "chip mono" }, a))),
      h("div", {}, h("h3", { class: "title", style: { "margin-bottom": "4px" } }, t("intent.task")), h("p", { class: "prose" }, p.description)),
      p.outcome ? h("div", {}, h("h3", { class: "title", style: { "margin-bottom": "4px" } }, t("intent.outcome")), h("p", { class: "prose" }, p.outcome), claimChips(p)) : null,
      h("div", {}, h("h3", { class: "title", style: { "margin-bottom": "4px" } }, tn("n.observations", observations.length)),
        h("ul", { class: "list" }, observations.map((obs) => h("li", {}, ui.badge("stance", obs.props.stance), h("div", { class: "grow" }, nodeLink(ctx, obs, obs.props.text)))))),
      h("div", { class: "row" }, ui.linkButton(t("intent.queries"), ctx.hrefWith({ tab: "ledger", intent: node.id, n: null }), { glyph: "ledger", class: "small" }), ui.linkButton(t("intent.trace"), ctx.hrefWith({ tab: "trace", intent: node.id, n: null }), { glyph: "trace", class: "small" })),
      parent, meta,
    ];
  }
  if (node.kind === "lead") {
    return [
      h("div", { class: "row wrapping" }, ui.badge("lead", p.status), p.assignee ? h("span", { class: "chip" }, icon("user"), p.assignee) : null, p.source ? h("span", { class: "chip mono" }, p.source) : null),
      h("p", { class: "prose" }, p.text),
      p.status === "open" ? h("div", { class: "row" },
        ui.gated(ctx, "analyst", ui.button(t("mission.lead_accept"), { glyph: "check", onclick: () => triage(ctx, m, node, "accepted") })),
        ui.gated(ctx, "analyst", ui.button(t("mission.lead_reject"), { glyph: "blocked", onclick: () => triage(ctx, m, node, "rejected") }))) : null,
      meta,
    ];
  }
  if (node.kind === "detection_candidate") {
    return [h("div", { class: "row wrapping" }, h("span", { class: "chip" }, p.kind), ui.tag(tk("stage", p.stage), "blue"), techniques(ctx, p.technique_ids)), h("p", { class: "prose" }, p.title),
      ui.linkButton(t("nav.detections"), ctx.href("detections", { c: node.ref }), { glyph: "detections" }), meta];
  }
  return [p.text ? h("p", { class: "prose" }, p.text) : null, ui.json(p), meta];
}

function nodeDrawer(ctx, m, node) {
  return ui.drawer({
    title: node.kind === "finding" ? node.props.title : `${tk("kind", node.kind)} ${node.ref}`,
    kicker: [h("span", { class: "row faint" }, icon(nodeIcon(node.kind)), tk("kind", node.kind)), h("span", { class: "mono faint" }, node.ref)],
    classification: node.classification, onClose: () => ctx.setQuery({ n: null }), body: drawerBody(ctx, m, node),
    actions: node.kind === "finding" ? [
      ui.gated(ctx, "analyst", ui.button(t("jobs.detection_run"), { glyph: "detections", dataset: { fkey: "detection-finding" }, onclick: () => detectionDialog(ctx, node, m.mission.id) })),
      ui.gated(ctx, "analyst", ui.button(node.review ? t("review.action_again") : t("review.action"), { kind: "primary", glyph: "check", dataset: { fkey: "review-finding" }, onclick: () => reviewDialog(ctx, node) })),
    ] : null,
  });
}

// ---------------------------------------------------------------- other tabs

function ledgerTab(ctx, m) {
  const status = ctx.q.status || "";
  const intent = ctx.q.intent || "";
  let rows = m.ledger;
  if (intent) rows = rows.filter((r) => r.intent_id === intent);
  const rejected = rows.filter((r) => r.status.startsWith("rejected")).length;
  const shown = rows.filter((r) => !status || (status === "rejected" ? r.status.startsWith("rejected") : r.status === status));
  const selected = ctx.q.row ? m.ledger.find((r) => r.id === ctx.q.row) : null;
  if (selected && !ctx.q.n) ctx.drawer(ledgerDrawer(ctx, selected, { [m.mission.id]: m.mission.title }, () => ctx.setQuery({ row: null })));
  const intentNode = intent ? m.byId.get(intent) : null;
  return [
    h("div", { class: "toolbar" },
      ui.segmented([
        { value: "", label: t("filter.all"), count: rows.length },
        { value: "ok", label: tk("qstatus", "ok"), count: rows.filter((r) => r.status === "ok").length },
        { value: "rejected", label: t("ledger.rejected"), count: rejected },
        { value: "error", label: tk("qstatus", "error"), count: rows.filter((r) => r.status === "error").length },
      ], status, (value) => ctx.setQuery({ status: value }), t("ledger.col.status")),
      intentNode ? h("span", { class: "chip" }, tk("kind", "intent"), " ", h("span", { class: "mono" }, intentNode.ref), h("button", { class: "ref", type: "button", "aria-label": t("action.clear"), onclick: () => ctx.setQuery({ intent: null }) }, "✕")) : null,
      h("span", { class: "spacer" }), h("a", { href: ctx.href("ledger", { mission: m.mission.id }) }, t("mission.open_op_ledger"))),
    ledgerTable(shown, { selected: ctx.q.row, onOpen: (row) => ctx.setQuery({ row: row.id, n: null }) }),
  ];
}

async function allSteps(missionId) {
  const out = [];
  let after = 0;
  for (let page = 0; page < 8; page += 1) {
    const batch = await api.get(`/api/missions/${missionId}/trace?after=${after}`, 20);
    out.push(...batch);
    if (batch.length < 500) break;
    after = batch[batch.length - 1].id;
  }
  return out;
}

function traceTab(ctx, m) {
  const role = ctx.q.role || "";
  const intent = ctx.q.intent || "";
  return ui.loader(() => allSteps(m.mission.id), (steps) => {
    const roles = [...new Set(steps.map((s) => s.role))];
    const totals = {};
    for (const s of steps) { totals[s.role] = totals[s.role] || { prompt: 0, completion: 0, cached: 0, steps: 0, failed: 0 }; totals[s.role].prompt += s.prompt_tokens; totals[s.role].cached += s.cached_tokens || 0; totals[s.role].completion += s.completion_tokens; totals[s.role].steps += 1; if (!s.ok) totals[s.role].failed += 1; }
    const shown = steps.filter((s) => (!role || s.role === role) && (!intent || s.intent_id === intent));
    return [
      h("div", { class: "toolbar" },
        ui.segmented([{ value: "", label: t("filter.all"), count: steps.length }, ...roles.map((r) => ({ value: r, label: tk("agent", r), count: totals[r].steps }))], role, (value) => ctx.setQuery({ role: value }), t("trace.role")),
        intent ? h("span", { class: "chip" }, tk("kind", "intent"), " ", h("span", { class: "mono" }, short(intent)), h("button", { class: "ref", type: "button", "aria-label": t("action.clear"), onclick: () => ctx.setQuery({ intent: null }) }, "✕")) : null),
      h("div", { class: "stats", style: { "margin-bottom": "12px" } }, roles.map((r) => ui.stat(tk("agent", r), `${fmt.compact(totals[r].prompt + totals[r].completion)}`, { title: t("trace.tokens_detail", { prompt: fmt.num(totals[r].prompt), completion: fmt.num(totals[r].completion), cached: fmt.num(totals[r].cached), steps: totals[r].steps, failed: totals[r].failed }) }))),
      ui.note(t("trace.truncated"), "", "info"),
      h("div", { style: { "margin-top": "12px" } }, traceList(shown)),
    ];
  }, { lines: 10 });
}

function reportTab(ctx, m) {
  const id = m.mission.id;
  if (!["closed", "failed"].includes(m.mission.status) && !ctx.q.build) {
    return ui.empty(t("report.not_ready"), t("report.not_ready_detail"), { icon: "reports" });
  }
  return ui.loader(() => api.get(`/api/missions/${id}/report`, 120), (text) => [
    h("div", { class: "toolbar" },
      ui.button(t("report.download_md"), { glyph: "download", onclick: () => ui.saveText(`mission-${short(id)}.md`, text, "text/markdown") }),
      ui.button(t("report.download_docx"), { glyph: "download", onclick: async () => { try { ui.saveBlob(`mission-${short(id)}.docx`, await api.blob(`/api/missions/${id}/report.docx`)); } catch (error) { ui.toast(error.detail || error.message, "error"); } } }),
      ui.button(t("action.print"), { class: "ghost", onclick: () => window.print() }),
      h("span", { class: "spacer" }), ui.classification(m.mission.classification)),
    h("article", { class: "panel report" }, markdown(text)),
  ], { lines: 12 });
}

function chatHistory(id) {
  try { return JSON.parse(sessionStorage.getItem(`ogar-chat-${id}`) || "[]"); } catch { return []; }
}

function chatTab(ctx, m) {
  const id = m.mission.id;
  const history = chatHistory(id);
  const log = h("ol", { class: "chat-log", "aria-live": "polite" }, history.map((turn) => chatTurn(ctx, m, turn)));
  const text = h("textarea", { class: "textarea", rows: "3", maxlength: "4000", required: true, placeholder: t("chat.placeholder"), "aria-label": t("chat.message"), style: { width: "100%" }, dataset: { fkey: "chat-text" } });
  text.disabled = !ctx.can("analyst");
  const send = ui.gated(ctx, "analyst", ui.button(t("chat.send"), { type: "submit", kind: "primary", glyph: "arrowright" }));
  const submit = async (event) => {
    event.preventDefault();
    const message = text.value.trim();
    if (!message) return;
    const mine = { who: "me", text: message, at: new Date().toISOString() };
    log.append(chatTurn(ctx, m, mine));
    const waiting = h("li", { class: "chat-turn agent" }, ui.skeleton(2));
    log.append(waiting);
    text.value = "";
    send.disabled = true;
    let reply;
    try {
      const result = await api.post(`/api/missions/${id}/chat`, { message });
      reply = { who: "agent", text: result.reply, actions: result.actions, at: new Date().toISOString() };
    } catch (error) {
      reply = { who: "error", text: ui.errorText(error) || t("state.offline"), at: new Date().toISOString() };
    }
    waiting.replaceWith(chatTurn(ctx, m, reply));
    send.disabled = !ctx.can("analyst");
    try { sessionStorage.setItem(`ogar-chat-${id}`, JSON.stringify([...history, mine, reply].slice(-60))); } catch { /* history is best effort */ }
    history.push(mine, reply);
    if (reply.actions && reply.actions.length) api.invalidate(`/api/missions/${id}`);
    log.lastElementChild.scrollIntoView({ block: "nearest" });
  };
  text.addEventListener("keydown", (event) => { if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) submit(event); });
  return h("div", { class: "chat" },
    ui.note([t("chat.note"), " ", h("span", { class: "faint" }, t("chat.session_only"))], "", "info"),
    history.length ? log : [log, ui.empty(t("chat.empty"), t("chat.empty_detail"), { icon: "chat", compact: true })],
    h("form", { class: "col chat-form", onsubmit: submit }, text, h("div", { class: "row" }, h("span", { class: "faint" }, h("kbd", {}, "Ctrl"), " ", h("kbd", {}, "Enter"), " ", t("chat.send_hint")), h("span", { class: "spacer" }), send)));
}

/** A follow-up the main agent suggests on a finished mission: one click starts it as a new mission
 *  that follows this one (parent_mission_id), then opens it. */
function followUpCard(ctx, m, action) {
  const button = ui.gated(ctx, "analyst", ui.button(t("chat.follow_up_start"), { kind: "primary", glyph: "play", dataset: { fkey: "follow-up" } }));
  const slot = h("div", { "aria-live": "polite" });
  button.addEventListener("click", async () => {
    if (button.disabled) return;
    button.disabled = true;
    slot.replaceChildren();
    try {
      const created = await api.post(`/api/operations/${ctx.op.id}/missions`, { title: action.title, input_text: action.input_text, parent_mission_id: m.mission.id, start: true });
      api.invalidate(`/api/operations/${ctx.op.id}`);
      ctx.go(["o", ctx.op.name, "m", created.id]);
    } catch (error) {
      button.disabled = false;
      slot.replaceChildren(ui.errorBox(error));
    }
  });
  return h("li", { class: "panel follow-up", style: { "flex-direction": "column", "align-items": "flex-start" } },
    h("div", { class: "row wrapping" }, ui.tag(t("chat.follow_up"), "blue", "arrowright"), h("strong", { class: "wrap" }, action.title)),
    h("p", { class: "prose wrap", style: { margin: "6px 0" } }, action.input_text),
    h("div", { class: "row" }, button), slot);
}

function chatTurn(ctx, m, turn) {
  const actions = turn.actions || [];
  const plain = actions.filter((a) => typeof a === "string");
  const followUps = actions.filter((a) => a && typeof a === "object" && a.kind === "follow_up");
  return h("li", { class: ["chat-turn", turn.who] },
    h("div", { class: "row faint" }, icon(turn.who === "me" ? "user" : turn.who === "error" ? "warning" : "chat"), turn.who === "me" ? t("chat.you") : turn.who === "error" ? t("state.error") : t("chat.agent"), h("span", { class: "mono" }, fmt.time(turn.at))),
    plain.length ? h("ul", { class: "chat-actions" }, plain.map((a) => h("li", {}, icon("check"), " ", a))) : null,
    h("div", { class: "prose" }, turn.text),
    followUps.length ? h("ul", { class: "list follow-ups" }, followUps.map((a) => followUpCard(ctx, m, a))) : null);
}

// ---------------------------------------------------------------- view

function header(ctx, m, tab) {
  const mission = m.mission;
  const hyps = m.of("hypothesis");
  const counts = {};
  for (const hyp of hyps) counts[hyp.props.status] = (counts[hyp.props.status] || 0) + 1;
  const tokens = m.snapshot.tokens;
  const live = mission.status === "open" || mission.status === "queued" || mission.status === "running";
  return [
    ui.viewHead({
      title: mission.title, classification: mission.classification,
      kicker: [ui.missionBadge(mission), h("span", { class: "chip" }, tk("input", mission.input_kind)), ui.actor(mission.created_by), ui.time(mission.created_at, "dt"),
        mission.effective_window && mission.effective_window.narrowed
          ? h("span", { class: "chip mono", title: t("mission.window_narrowed_title") }, icon("clock"), t("mission.window_narrowed"), " ", fmt.window(mission.effective_window.from, mission.effective_window.to))
          : null,
        mission.parent_mission_id ? h("a", { class: "chip", href: ctx.hrefMission(mission.parent_mission_id), title: t("missions.rerun") }, icon("refresh"), t("mission.previous_run")) : null,
        h("span", { class: "mono faint", title: t("trace.tokens_title") }, `${fmt.compact(tokens.prompt)} + ${fmt.compact(tokens.completion)} tok (${t("trace.cached", { n: fmt.compact(tokens.cached || 0) })})`)],
      actions: [ui.VERDICT_ORDER.filter((v) => counts[v]).map((v) => ui.badge("verdict", v, `${tk("verdict", v)} ${counts[v]}`)),
        m.of("gap").length ? h("span", { class: "badge tone-violet" }, icon("eyeoff"), tn("n.gaps", m.of("gap").length)) : null],
    }),
    live ? ui.note(t("mission.live_note"), "", "play") : null,
    h("div", { class: "mission-meta" },
      mission.summary ? h("details", { class: "summary", open: tab === "hunt" && !ctx.q.n ? true : null }, h("summary", {}, t("mission.summary")), h("p", { class: "prose" }, mission.summary), claimChips(mission.summary_claims || {})) : null,
      h("details", { class: "summary" }, h("summary", {}, t("mission.input")), h("p", { class: "prose mono" }, mission.input_text)),
      mission.parent_mission_id ? ui.loader(() => api.get(`/api/missions/${mission.id}/diff`, 120), (diff) => diffBlock(diff), { lines: 1, onError: () => h("span") }) : null),
  ];
}

function diffBlock(diff) {
  const line = (label, items, tone) => (items.length ? h("div", { class: "row top wrapping" }, ui.tag(label, tone), h("div", { class: "grow wrap" }, items.join(" · "))) : null);
  return h("details", { class: "summary" }, h("summary", { class: diff.changed ? "fg-amber" : "" }, diff.changed ? t("diff.changed") : t("diff.unchanged")),
    h("div", { class: "col", style: { "margin-top": "6px" } },
      line(t("diff.verdicts"), diff.verdict_changes, "amber"), line(t("diff.new_findings"), diff.new_findings, "red"), line(t("diff.gone_findings"), diff.gone_findings, "green"),
      line(t("diff.still"), diff.still_present, "grey"), line(t("diff.new_entities"), diff.new_entities, "red"), line(t("diff.gone_entities"), diff.gone_entities, "grey")));
}

function subscribe(ctx, id) {
  ctx.live(`mission:${id}`, (signal) => {
    let timer = null;
    liveEvents.set(id, []);
    api.stream(`/api/missions/${id}/events`, (event) => {
      const list = liveEvents.get(id) || [];
      list.unshift(event);
      liveEvents.set(id, list.slice(0, 200));
      clearTimeout(timer);
      timer = setTimeout(() => emit("refresh", `/api/missions/${id}`), 600); // one refresh per burst
    }, signal);
  });
}

export function view(ctx) {
  const id = ctx.route.missionId;
  const tab = TABS.includes(ctx.q.tab) ? ctx.q.tab : "hunt";
  // keep the stream across re-renders: asked for before the (possibly uncached) data returns
  if (liveMissions.has(id)) subscribe(ctx, id);
  return ui.loader(
    () => Promise.all([api.get(`/api/missions/${id}`), api.get(`/api/missions/${id}/ledger`)]),
    ([snapshot, ledger]) => {
      if (snapshot.mission.operation_id !== ctx.op.id) return ui.empty(t("state.not_found"), t("mission.other_operation"), { icon: "warning", action: ui.linkButton(t("nav.missions"), ctx.href("missions")) });
      const m = model(snapshot, ledger);
      ctx.crumb(m.mission.title);
      if (m.mission.status === "open" || m.mission.status === "queued" || m.mission.status === "running") { liveMissions.add(id); subscribe(ctx, id); }
      else liveMissions.delete(id);
      const selected = ctx.q.n ? m.byRef.get(ctx.q.n) : null;
      if (selected) ctx.drawer(nodeDrawer(ctx, m, selected));
      else if (ctx.q.n) ctx.drawer(ui.drawer({ title: t("state.not_found"), onClose: () => ctx.setQuery({ n: null }), body: ui.note(t("mission.node_missing", { ref: ctx.q.n }), "amber", "warning") }));
      const body = tab === "hunt" ? huntTab(ctx, m)
        : tab === "graph" ? huntGraph(snapshot, { selected: ctx.q.n, onSelect: (node) => ctx.setQuery({ n: node.ref }) })
        : tab === "ledger" ? ledgerTab(ctx, m)
        : tab === "trace" ? traceTab(ctx, m)
        : tab === "report" ? reportTab(ctx, m)
        : chatTab(ctx, m);
      return [
        header(ctx, m, tab),
        ui.tabs(TABS.map((key) => ({ id: key, label: tk("tab", key), icon: TAB_ICON[key], title: missionTabHint(key), count: key === "ledger" ? ledger.length : undefined })), tab,
          (next) => ctx.setQuery({ tab: next === "hunt" ? null : next, row: null, status: null, role: null, intent: null }, false), t("mission.tabs")),
        h("div", { role: "tabpanel", "aria-label": tk("tab", tab) }, body),
      ];
    },
    { lines: 12, onError: (error) => (error.status === 404 || error.status === 422 ? ui.empty(t("state.not_found"), t("mission.missing"), { icon: "warning", action: ui.linkButton(t("nav.missions"), ctx.href("missions")) }) : null) });
}
