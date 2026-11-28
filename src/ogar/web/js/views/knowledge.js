// Environment knowledge: assets discovered in the data and facts stated by analysts.
// A fact is context for the analyst, never an exclusion. Facts are only revoked, never edited.

import * as api from "../api.js";
import { emit } from "../bus.js";
import { h, icon } from "../dom.js";
import { fmt, t, tk, tn } from "../i18n.js";
import { discoveryButton } from "../jobs.js";
import { reviewBadge } from "../review.js";
import * as ui from "../ui.js";

const ROLES = ["vulnerability_scanner", "printer", "domain_controller", "dns_server", "proxy", "mail_server", "file_server", "web_server", "database", "backup_server", "monitoring", "jump_host", "admin_workstation", "network_device", "iot", "honeypot", "other"];
const ASSET_KINDS = ["host", "ip", "subnet", "account", "service"];
const ORIGINS = ["discovery", "import", "manual"];
const ASSET_TO_FACT_KIND = { host: "host", ip: "ip", subnet: "cidr", account: "account" };
const ASSETS_SHOWN = 300;
const FACT_KINDS = ["host", "ip", "cidr", "account", "process", "domain"];
const STATES = ["active", "proposed", "expired", "revoked", "rejected"];

/** Drop cached knowledge GETs and redraw. Through the bus so that it also works when the view was
 *  drawn again while a dialog was open (a stale ctx would not redraw). */
const refresh = () => emit("refresh", "/api/environments/");

const mono = (text) => h("span", { class: "mono" }, text);
/** "finding:content:6cf8d1d41352ac28423b4c28" -> "finding 6cf8d1d4" (full value in the title). */
const shortRef = (ref) => { const parts = String(ref).split(":"); return parts.length > 1 ? `${parts[0]} ${parts[parts.length - 1].slice(0, 8)}` : String(ref).slice(0, 20); };
const dash = () => h("span", { class: "faint" }, "–");
const lower = (value) => String(value ?? "").toLowerCase();

// ---------------------------------------------------------------- facts: state and matching

function factState(fact) {
  if (fact.status === "proposed") return "proposed";
  if (fact.status === "rejected") return "rejected";
  if (fact.revoked_at) return "revoked";
  if (fact.valid_until && new Date(fact.valid_until).getTime() < Date.now()) return "expired";
  return "active";
}

function stateTag(fact) {
  const state = factState(fact);
  if (state === "active") return ui.tag(t("knowledge.state_active"), "green", "check");
  if (state === "proposed") return ui.tag(t("knowledge.state_proposed"), "amber", "clock");
  if (state === "rejected") return ui.tag(t("knowledge.state_rejected"), "grey", "blocked");
  if (state === "expired") return ui.tag(t("knowledge.state_expired"), "grey", "clock");
  return ui.tag(t("knowledge.state_revoked"), "grey", "blocked");
}

/** A fact is about an asset when its subject equals the asset's key, a name or an address. */
function matches(fact, asset) {
  const subject = lower(fact.subject);
  return [asset.key, ...(asset.names || []), ...(asset.ips || [])].some((v) => lower(v) === subject);
}

function factText(fact) {
  return [fact.subject, fact.statement, fact.role, tk("knowledge.role", fact.role), fact.author, fact.proposed_by, fact.source_ref, fact.ref, fact.expected_behaviour, ...(fact.explains_techniques || [])].filter(Boolean).join(" ").toLowerCase();
}

function assetText(asset) {
  return [asset.key, ...(asset.names || []), ...(asset.ips || []), asset.os, ...(asset.seen_in || []).map((s) => s.dataset)].filter(Boolean).join(" ").toLowerCase();
}

const subjectCell = (fact) => h("span", { class: "row" }, h("span", { class: "chip" }, tk("knowledge.kind", fact.subject_kind)), mono(fact.subject));
const explains = (fact) => fact.explains_techniques || [];
/** ADR-023: techniques a fact explains, as chips labelled "explains"; context-only otherwise. */
const explainsCell = (ctx, fact) => (explains(fact).length
  ? h("span", { class: "row", style: { gap: "4px", "flex-wrap": "nowrap" }, title: t("knowledge.explains_title") }, h("span", { class: "faint" }, t("knowledge.explains")), explains(fact).map((id) => ui.technique(id, ctx.op.name)))
  : h("span", { class: "faint", title: t("knowledge.context_only_title") }, t("knowledge.context_only")));
const validUntil = (fact) => (fact.valid_until ? ui.time(fact.valid_until) : h("span", { class: "faint" }, t("knowledge.no_expiry")));

// ---------------------------------------------------------------- add-fact dialog

function roleOptions() {
  const sorted = ROLES.filter((r) => r !== "other").map((r) => ({ value: r, label: tk("knowledge.role", r) })).sort((a, b) => a.label.localeCompare(b.label));
  return [...sorted, { value: "other", label: tk("knowledge.role", "other") }];
}

function endOfDay(value) {
  if (!value) return null;
  const date = new Date(`${value}T23:59:59`);
  return Number.isNaN(date.getTime()) ? undefined : date;
}

/** Dialog for a new fact. prefill: {subject, kind}. */
function addFactDialog(ctx, env, prefill = {}) {
  const subject = h("input", { class: "input", type: "text", maxlength: "255", value: prefill.subject || "", autocomplete: "off", spellcheck: "false", required: true, autofocus: true });
  const kind = ui.select([
    { value: "", label: t("knowledge.kind_auto") },
    ...FACT_KINDS.map((k) => ({ value: k, label: tk("knowledge.kind", k) })),
  ], prefill.kind || "", (value) => showHint(value));
  const kindHint = h("span", { "aria-live": "polite" });
  const showHint = (value) => kindHint.replaceChildren(value === "process" || value === "domain" ? t(`knowledge.kind_hint.${value}`) : "");
  const role = ui.select(roleOptions(), "other", () => {});
  const statement = h("textarea", { class: "textarea", rows: "4", maxlength: "500", required: true, placeholder: t("knowledge.statement_placeholder") });
  const expected = h("input", { class: "input", type: "text", maxlength: "300", autocomplete: "off", placeholder: t("knowledge.expected_placeholder") });
  const until = h("input", { class: "input", type: "date" });
  const techniques = h("input", { class: "input mono", type: "text", maxlength: "300", autocomplete: "off", spellcheck: "false", placeholder: t("knowledge.explains_placeholder") });
  const slot = h("div");
  let dialog = null;
  let submit = null;
  showHint(kind.value);

  const send = async () => {
    slot.replaceChildren();
    const problem = (message) => slot.replaceChildren(ui.errorBox(new Error(message)));
    if (!subject.value.trim()) return problem(t("knowledge.err_subject"));
    if (!statement.value.trim()) return problem(t("knowledge.err_statement"));
    const end = endOfDay(until.value);
    if (end === undefined) return problem(t("knowledge.err_date"));
    if (end && end.getTime() < Date.now()) return problem(t("knowledge.err_past"));
    const body = { subject: subject.value.trim(), role: role.value, statement: statement.value.trim() };
    if (kind.value) body.kind = kind.value;
    if (expected.value.trim()) body.expected_behaviour = expected.value.trim();
    if (end) body.valid_until = end.toISOString();
    body.explains_techniques = techniques.value.split(/[\s,;]+/).map((id) => id.trim().toUpperCase()).filter(Boolean);
    submit.disabled = true;
    try {
      await api.post(`/api/environments/${encodeURIComponent(env)}/facts`, body);
      dialog.close();
      ctx.toast(t("knowledge.added"));
      refresh();
    } catch (error) {
      submit.disabled = false;
      slot.replaceChildren(ui.errorBox(error));
    }
  };
  submit = ui.button(t("knowledge.add_submit"), { kind: "primary", onclick: send });

  dialog = ui.dialog({
    title: t("knowledge.add"),
    wide: true,
    body: h("div", { class: "col", style: { gap: "12px" } },
      ui.note(t("knowledge.author_note", { actor: ctx.session.actor }), "", "info"),
      ui.field(t("knowledge.subject"), subject, t("knowledge.subject_help")),
      h("div", { class: "row top", style: { gap: "12px" } },
        h("div", { class: "grow" }, ui.field(t("knowledge.subject_kind"), kind, kindHint)),
        h("div", { class: "grow" }, ui.field(t("knowledge.col.role"), role))),
      ui.field(t("knowledge.col.statement"), statement, t("knowledge.statement_help")),
      ui.field(t("knowledge.col.expected"), expected, t("knowledge.expected_help")),
      ui.field(t("knowledge.explains_field"), techniques, t("knowledge.explains_help")),
      ui.field(t("knowledge.valid_until"), until, t("knowledge.valid_help")),
      slot),
    actions: [ui.button(t("action.cancel"), { onclick: () => dialog.close() }), submit],
  });
  return dialog;
}

// ---------------------------------------------------------------- revoke

async function revoke(ctx, env, fact) {
  const confirmed = await ui.confirm({
    title: t("knowledge.revoke_title"),
    body: h("div", { class: "col", style: { gap: "8px" } },
      h("div", {}, subjectCell(fact), " ", h("span", { class: "chip" }, tk("knowledge.role", fact.role))),
      h("div", { class: "prose wrap" }, fact.statement),
      ui.note(t("knowledge.revoke_text", { actor: ctx.session.actor }), "amber", "warning")),
    confirmLabel: t("knowledge.revoke_confirm"),
    tone: "danger",
  });
  if (!confirmed) return;
  try {
    await api.post(`/api/environments/${encodeURIComponent(env)}/facts/${encodeURIComponent(fact.id)}/revoke`, {});
    ctx.toast(t("knowledge.revoked"));
  } catch (error) {
    ctx.toast(error.detail || error.message, "error");
  }
  refresh();
}

// ---------------------------------------------------------------- proposals: accept, reject

async function accept(ctx, env, fact) {
  const confirmed = await ui.confirm({
    title: t("knowledge.accept_title"),
    body: h("div", { class: "col", style: { gap: "8px" } },
      h("div", {}, subjectCell(fact)),
      h("div", { class: "prose wrap" }, fact.statement),
      explains(fact).length ? ui.note([h("strong", {}, t("knowledge.accept_explains", { techniques: explains(fact).join(", "), subject: fact.subject })), " ", t("knowledge.accept_explains_detail")], "amber", "warning") : null,
      ui.note(t("knowledge.accept_text", { actor: ctx.session.actor }), "", "info")),
    confirmLabel: t("knowledge.accept_confirm"),
  });
  if (!confirmed) return;
  try {
    await api.post(`/api/environments/${encodeURIComponent(env)}/facts/${encodeURIComponent(fact.id)}/accept`, {});
    ctx.toast(t("knowledge.accepted"));
  } catch (error) {
    ctx.toast(error.detail || error.message, "error");
  }
  refresh();
}

/** Rejecting needs a reason: the row stays in the database with who, when and why. */
function rejectDialog(ctx, env, fact) {
  const reason = h("textarea", { class: "textarea", rows: "3", maxlength: "500", required: true, autofocus: true });
  const slot = h("div");
  let dialog = null;
  let submit = null;
  const send = async () => {
    slot.replaceChildren();
    const text = reason.value.trim();
    if (!text) return slot.replaceChildren(ui.errorBox(new Error(t("knowledge.err_reject_reason"))));
    submit.disabled = true;
    try {
      await api.post(`/api/environments/${encodeURIComponent(env)}/facts/${encodeURIComponent(fact.id)}/reject`, { reason: text });
      dialog.close();
      ctx.toast(t("knowledge.rejected"));
      refresh();
    } catch (error) {
      submit.disabled = false;
      slot.replaceChildren(ui.errorBox(error));
    }
  };
  submit = ui.button(t("knowledge.reject_confirm"), { kind: "danger", onclick: send });
  dialog = ui.dialog({
    title: t("knowledge.reject_title"),
    wide: true,
    body: h("div", { class: "col", style: { gap: "12px" } },
      h("div", {}, subjectCell(fact)),
      h("div", { class: "prose wrap" }, fact.statement),
      ui.note(t("knowledge.reject_text", { actor: ctx.session.actor }), "amber", "warning"),
      ui.field(t("knowledge.reject_reason"), reason, t("review.reason_help")),
      slot),
    actions: [ui.button(t("action.cancel"), { onclick: () => dialog.close() }), submit],
  });
  return dialog;
}

const proposalButtons = (ctx, env, fact, small = false) => [
  ui.gated(ctx, "analyst", ui.button(t("knowledge.accept"), { glyph: small ? null : "check", class: small ? "small" : "", onclick: () => accept(ctx, env, fact) }), { ignoreArchive: true }),
  ui.gated(ctx, "analyst", ui.button(t("knowledge.reject"), { glyph: small ? null : "blocked", class: small ? "small" : "", onclick: () => rejectDialog(ctx, env, fact) }), { ignoreArchive: true }),
];

// ---------------------------------------------------------------- drawers

function factDrawer(ctx, env, fact, assets, close) {
  const about = assets.filter((a) => matches(fact, a));
  const state = factState(fact);
  const closed = state === "revoked" || state === "proposed" || state === "rejected";
  ctx.drawer(ui.drawer({
    title: fact.subject,
    kicker: [stateTag(fact), h("span", { class: "chip" }, tk("knowledge.kind", fact.subject_kind)), h("span", { class: "chip" }, tk("knowledge.role", fact.role))],
    classification: fact.classification,
    onClose: close,
    body: [
      h("div", {}, h("h3", { class: "title", style: { "margin-bottom": "6px" } }, t("knowledge.col.statement")), h("div", { class: "prose wrap" }, fact.statement)),
      fact.expected_behaviour ? h("div", {}, h("h3", { class: "title", style: { "margin-bottom": "6px" } }, t("knowledge.col.expected")), h("div", { class: "prose wrap" }, fact.expected_behaviour)) : null,
      state === "proposed" ? ui.note(t("knowledge.proposed_note"), "amber", "clock") : explains(fact).length ? ui.note(t("knowledge.explains_short"), "blue", "check") : ui.note(t("knowledge.context_short"), "", "info"),
      state === "proposed" && explains(fact).length ? ui.note(t("knowledge.proposal_explains_warning", { techniques: explains(fact).join(", "), subject: fact.subject }), "amber", "warning") : null,
      ui.kv([
        [t("knowledge.subject"), subjectCell(fact)],
        [t("knowledge.col.role"), tk("knowledge.role", fact.role)],
        [t("knowledge.explains_field"), explainsCell(ctx, fact)],
        [state === "proposed" || state === "rejected" ? t("knowledge.proposed_by") : t("knowledge.col.author"), h("span", { class: "row" }, ui.actor(fact.proposed_by || fact.author), ui.time(fact.created_at, "dt"))],
        fact.proposed_by && state === "active" ? [t("knowledge.proposed_by"), ui.actor(fact.proposed_by)] : null,
        fact.source_ref ? [t("knowledge.source_ref"), mono(fact.source_ref)] : null,
        fact.decided_by ? [t("knowledge.decided_by"), h("span", { class: "row" }, ui.actor(fact.decided_by), ui.time(fact.decided_at, "dt"))] : null,
        fact.decision_reason ? [t("knowledge.decision_reason"), h("span", { class: "wrap" }, fact.decision_reason)] : null,
        [t("knowledge.col.valid_until"), validUntil(fact)],
        fact.revoked_at ? [t("knowledge.revoked_by"), h("span", { class: "row" }, ui.actor(fact.revoked_by), ui.time(fact.revoked_at, "dt"))] : null,
        [t("knowledge.environment"), mono(fact.environment)],
        [t("knowledge.fact_ref"), ui.ref(fact.ref, fact.id)],
      ]),
      h("div", {},
        h("h3", { class: "title", style: { "margin-bottom": "6px" } }, t("knowledge.matching_assets", { n: about.length })),
        about.length
          ? h("div", { class: "row wrapping", style: { gap: "4px" } }, about.map((a) => h("a", { class: "chip mono", href: ctx.href("knowledge", { tab: "assets", asset: a.id }), title: t("knowledge.open_asset") }, `${a.key}`)))
          : h("div", { class: "muted" }, t("knowledge.no_matching_assets"))),
    ],
    actions: state === "proposed" ? proposalButtons(ctx, env, fact)
      : closed ? null : ui.gated(ctx, "analyst", ui.button(t("knowledge.revoke"), { glyph: "blocked", onclick: () => revoke(ctx, env, fact) }), { ignoreArchive: true }),
  }));
}

function assetDrawer(ctx, env, asset, facts, close) {
  const about = facts.filter((f) => matches(f, asset)).sort((a, b) => (a.created_at < b.created_at ? 1 : -1));
  ctx.drawer(ui.drawer({
    title: asset.key,
    kicker: [h("span", { class: "chip" }, tk("knowledge.asset_kind", asset.kind)), h("span", { class: "chip" }, tk("knowledge.origin", asset.origin))],
    classification: asset.classification,
    onClose: close,
    body: [
      ui.kv([
        [t("knowledge.col.key"), mono(asset.key)],
        [t("knowledge.col.names"), (asset.names || []).length ? h("span", { class: "row wrapping", style: { gap: "4px" } }, asset.names.map((n) => h("span", { class: "chip mono" }, n))) : null],
        [t("knowledge.col.ips"), (asset.ips || []).length ? h("span", { class: "row wrapping", style: { gap: "4px" } }, asset.ips.map((n) => h("span", { class: "chip mono" }, n))) : null],
        [t("knowledge.col.os"), asset.os],
        [t("knowledge.col.first_seen"), ui.time(asset.first_seen, "dt")],
        [t("knowledge.col.last_seen"), ui.time(asset.last_seen, "dt")],
        [t("knowledge.col.origin"), tk("knowledge.origin", asset.origin)],
        [t("knowledge.environment"), mono(asset.environment)],
      ]),
      h("div", {},
        h("h3", { class: "title", style: { "margin-bottom": "6px" } }, t("knowledge.seen_in", { n: (asset.seen_in || []).length })),
        (asset.seen_in || []).length
          ? h("div", { class: "row wrapping", style: { gap: "4px" } }, asset.seen_in.map((s) => h("span", { class: "chip mono" }, [s.cluster, s.dataset].filter(Boolean).join(" / "))))
          : h("div", { class: "muted" }, "–")),
      h("div", {},
        h("h3", { class: "title", style: { "margin-bottom": "6px" } }, t("knowledge.facts_about", { n: about.length })),
        about.length
          ? h("ul", { class: "list" }, about.map((f) => h("li", { style: { "align-items": "center" } },
            stateTag(f),
            h("div", { class: "grow" }, h("a", { href: ctx.href("knowledge", { tab: "facts", fact: f.ref, state: "all" }) }, tk("knowledge.role", f.role)), h("div", { class: "faint clip", title: f.statement }, f.statement)),
            ui.time(f.created_at))))
          : h("div", { class: "muted" }, t("knowledge.no_facts_about"))),
    ],
    actions: ui.gated(ctx, "analyst", ui.button(t("knowledge.add_about"), { glyph: "plus", onclick: () => addFactDialog(ctx, env, { subject: asset.key, kind: ASSET_TO_FACT_KIND[asset.kind] || "" }) }), { ignoreArchive: true }),
  }));
}

// ---------------------------------------------------------------- facts tab

function factsTab(ctx, env, facts, assets) {
  const q = ctx.q;
  const state = [...STATES, "all"].includes(q.state) ? q.state : "active";
  const counts = { active: 0, proposed: 0, expired: 0, revoked: 0, rejected: 0 };
  for (const f of facts) counts[factState(f)] += 1;
  const needle = lower(q.q);
  const rows = facts
    .filter((f) => (state === "all" || factState(f) === state) && (!needle || factText(f).includes(needle)))
    .sort((a, b) => (a.created_at < b.created_at ? 1 : -1));
  const addButton = ui.gated(ctx, "analyst", ui.button(t("knowledge.add"), { kind: "primary", glyph: "plus", onclick: () => addFactDialog(ctx, env), dataset: { fkey: "add-fact" } }), { ignoreArchive: true });

  const toolbar = h("div", { class: "toolbar" },
    ui.search(q.q, (value) => ctx.setQuery({ q: value }), t("knowledge.filter_facts")),
    ui.segmented([
      { value: "active", label: t("knowledge.state_active"), count: counts.active },
      { value: "proposed", label: t("knowledge.state_proposed"), count: counts.proposed },
      { value: "expired", label: t("knowledge.state_expired"), count: counts.expired },
      { value: "revoked", label: t("knowledge.state_revoked"), count: counts.revoked },
      ...(counts.rejected || state === "rejected" ? [{ value: "rejected", label: t("knowledge.state_rejected"), count: counts.rejected }] : []),
      { value: "all", label: t("filter.all"), count: facts.length },
    ], state, (value) => ctx.setQuery({ state: value === "active" ? null : value }), t("knowledge.col.state")),
    h("span", { class: "spacer" }), addButton);

  if (!facts.length) {
    return [toolbar, ui.empty(t("knowledge.no_facts"), t("knowledge.no_facts_detail"), { icon: "knowledge", command: "ogar asset import <facts.csv>" })];
  }
  const proposals = state === "proposed";
  const proposalColumns = [
    { label: t("knowledge.subject"), cls: "fit", sort: (f) => f.subject, render: subjectCell },
    { label: t("knowledge.col.statement"), render: (f) => h("span", { class: "clip", title: f.statement }, f.statement) },
    { label: t("knowledge.col.explains"), cls: "fit", render: (f) => explainsCell(ctx, f) },
    { label: t("knowledge.col.source"), cls: "fit", sort: (f) => f.source_ref || "", render: (f) => (f.source_ref ? h("span", { class: "mono muted", title: f.source_ref }, shortRef(f.source_ref)) : dash()) },
    { label: t("knowledge.col.proposed_by"), cls: "fit", sort: (f) => f.proposed_by || f.author, render: (f) => ui.actor(f.proposed_by || f.author) },
    { label: t("knowledge.col.created"), cls: "fit", sort: (f) => f.created_at, render: (f) => ui.time(f.created_at) },
    { label: "", cls: "fit", render: (f) => h("span", { class: "row", style: { gap: "4px" } }, proposalButtons(ctx, env, f, true)) },
  ];
  const columns = proposals ? proposalColumns : [
    { label: t("knowledge.col.state"), cls: "fit", sort: (f) => factState(f), render: stateTag },
    { label: t("knowledge.subject"), cls: "fit", sort: (f) => f.subject, render: subjectCell },
    { label: t("knowledge.col.role"), cls: "fit", sort: (f) => tk("knowledge.role", f.role), render: (f) => tk("knowledge.role", f.role) },
    { label: t("knowledge.col.statement"), render: (f) => h("span", { class: "clip", title: f.statement }, f.statement) },
    { label: t("knowledge.col.explains"), cls: "fit", render: (f) => explainsCell(ctx, f) },
    { label: t("knowledge.col.expected"), render: (f) => (f.expected_behaviour ? h("span", { class: "clip muted", title: f.expected_behaviour }, f.expected_behaviour) : dash()) },
    { label: t("knowledge.col.author"), cls: "fit", sort: (f) => f.author, render: (f) => ui.actor(f.author) },
    { label: t("knowledge.col.created"), cls: "fit", sort: (f) => f.created_at, render: (f) => ui.time(f.created_at) },
    { label: t("knowledge.col.valid_until"), cls: "fit", sort: (f) => f.valid_until, render: validUntil },
  ];
  const empty = proposals && !facts.some((f) => factState(f) === "proposed")
    ? ui.empty(t("knowledge.no_proposals"), t("knowledge.no_proposals_detail"), { icon: "knowledge" })
    : ui.empty(t("state.no_match"), null, { compact: true, icon: "filter" });
  return [
    toolbar,
    proposals ? h("div", { style: { "margin-bottom": "12px" } }, ui.note(t("knowledge.proposed_note"), "amber", "clock")) : null,
    proposals && rows.some((f) => explains(f).length) ? h("div", { style: { "margin-bottom": "12px" } }, ui.note(t("knowledge.proposals_explain_note"), "amber", "warning")) : null,
    ui.table(columns, rows, {
      key: (f) => f.ref, selected: q.fact, onOpen: (f) => ctx.setQuery({ fact: f.ref }), label: t("knowledge.tab_facts"),
      rowAttrs: (f) => (factState(f) === "proposed" ? { class: "proposed" } : {}),
      empty,
    }),
  ];
}

// ---------------------------------------------------------------- assets tab

function assetsTab(ctx, env, facts, assets) {
  const q = ctx.q;
  const kind = ASSET_KINDS.includes(q.kind) ? q.kind : "";
  const origin = ORIGINS.includes(q.origin) ? q.origin : "";
  const needle = lower(q.q);
  const activeFacts = facts.filter((f) => factState(f) === "active");
  const inScope = assets.filter((a) => (!origin || a.origin === origin) && (!needle || assetText(a).includes(needle)));
  const kindCount = (k) => inScope.filter((a) => a.kind === k).length;
  const rows = inScope.filter((a) => !kind || a.kind === kind);

  const toolbar = h("div", { class: "toolbar" },
    ui.search(q.q, (value) => ctx.setQuery({ q: value }), t("knowledge.filter_assets")),
    ui.segmented([
      { value: "", label: t("filter.all"), count: inScope.length },
      ...ASSET_KINDS.filter((k) => assets.some((a) => a.kind === k)).map((k) => ({ value: k, label: tk("knowledge.asset_kind", k), count: kindCount(k) })),
    ], kind, (value) => ctx.setQuery({ kind: value }), t("knowledge.col.kind")),
    ui.select([{ value: "", label: t("knowledge.any_origin") }, ...ORIGINS.map((o) => ({ value: o, label: tk("knowledge.origin", o) }))], origin, (value) => ctx.setQuery({ origin: value }), { "aria-label": t("knowledge.col.origin") }));

  if (!assets.length) {
    return [toolbar, ui.empty(t("knowledge.no_assets"), t("knowledge.no_assets_detail"), { icon: "host", action: discoveryButton(ctx, { kind: "primary" }) })];
  }
  const shown = rows.slice(0, ASSETS_SHOWN);
  const chipsOf = (items, limit) => (items.length
    ? h("span", { class: "row", style: { gap: "4px", overflow: "hidden" } }, items.slice(0, limit).map((v) => h("span", { class: "chip mono" }, v)), items.length > limit ? h("span", { class: "faint" }, `+${items.length - limit}`) : null)
    : dash());
  const columns = [
    { label: t("knowledge.col.kind"), cls: "fit", sort: (a) => a.kind, render: (a) => h("span", { class: "chip" }, tk("knowledge.asset_kind", a.kind)) },
    { label: t("knowledge.col.key"), cls: "fit", sort: (a) => a.key, render: (a) => mono(a.key) },
    { label: t("knowledge.col.names"), render: (a) => chipsOf((a.names || []).filter((n) => n !== a.key), 3) },
    { label: t("knowledge.col.ips"), render: (a) => chipsOf(a.ips || [], 3) },
    { label: t("knowledge.col.os"), cls: "fit", sort: (a) => a.os || "", render: (a) => a.os || dash() },
    { label: t("knowledge.col.seen_in"), render: (a) => chipsOf([...new Set((a.seen_in || []).map((s) => [s.cluster, s.dataset].filter(Boolean).join(" / ")))], 3) },
    { label: t("knowledge.col.first_seen"), cls: "fit", sort: (a) => a.first_seen, render: (a) => ui.time(a.first_seen) },
    { label: t("knowledge.col.last_seen"), cls: "fit", sort: (a) => a.last_seen, render: (a) => ui.time(a.last_seen) },
    { label: t("knowledge.col.origin"), cls: "fit", sort: (a) => a.origin, render: (a) => h("span", { class: "chip" }, tk("knowledge.origin", a.origin)) },
    {
      label: t("knowledge.col.facts"), cls: "fit num", title: t("knowledge.facts_count_title"),
      sort: (a) => activeFacts.filter((f) => matches(f, a)).length,
      render: (a) => {
        const n = activeFacts.filter((f) => matches(f, a)).length;
        return n ? h("a", { href: ctx.href("knowledge", { tab: "facts", q: a.key }), title: t("knowledge.show_facts") }, fmt.num(n)) : dash();
      },
    },
  ];
  return [
    toolbar,
    ui.table(columns, shown, {
      key: (a) => a.id, selected: q.asset, onOpen: (a) => ctx.setQuery({ asset: a.id }), label: t("knowledge.tab_assets"),
      empty: ui.empty(t("state.no_match"), null, { compact: true, icon: "filter" }),
    }),
    h("div", { class: "faint", style: { "margin-top": "8px" } }, rows.length > ASSETS_SHOWN ? t("knowledge.assets_capped", { shown: fmt.num(ASSETS_SHOWN), total: fmt.num(rows.length) }) : tn("knowledge.assets_shown", rows.length)),
  ];
}

// ---------------------------------------------------------------- reviews tab

function reviewsTab(ctx, reviews) {
  const needle = lower(ctx.q.q);
  const rows = reviews.filter((r) => !needle || [r.finding_title, r.reason, r.reviewer, r.verdict, tk("review", r.verdict)].join(" ").toLowerCase().includes(needle));
  const toolbar = h("div", { class: "toolbar" }, ui.search(ctx.q.q, (value) => ctx.setQuery({ q: value }), t("knowledge.filter_reviews")));
  if (!reviews.length) return [toolbar, ui.empty(t("knowledge.no_reviews"), t("knowledge.no_reviews_detail"), { icon: "finding" })];
  const missionLink = (r) => {
    const op = ctx.ops.find((o) => o.id === r.operation_id);
    return r.mission_id && op ? h("a", { href: `#/o/${encodeURIComponent(op.name)}/m/${encodeURIComponent(r.mission_id)}`, title: t("knowledge.open_mission") }, r.finding_title) : r.finding_title;
  };
  const columns = [
    { label: t("knowledge.col.when"), cls: "fit", sort: (r) => r.created_at, render: (r) => ui.time(r.created_at) },
    { label: t("knowledge.col.reviewer"), cls: "fit", sort: (r) => r.reviewer, render: (r) => ui.actor(r.reviewer) },
    { label: t("knowledge.col.verdict"), cls: "fit", sort: (r) => r.verdict, render: (r) => reviewBadge(r) },
    { label: t("knowledge.col.finding"), render: (r) => h("span", { class: "clip", title: r.finding_title }, missionLink(r)) },
    { label: t("knowledge.col.reason"), render: (r) => h("span", { class: "clip muted", title: r.reason }, r.reason) },
  ];
  return [
    toolbar,
    h("div", { style: { "margin-bottom": "12px" } }, ui.note(t("knowledge.reviews_note"), "", "info")),
    ui.table(columns, rows, { key: (r) => r.id, label: t("knowledge.tab_reviews"), empty: ui.empty(t("state.no_match"), null, { compact: true, icon: "filter" }) }),
  ];
}

// ---------------------------------------------------------------- view

export function view(ctx) {
  const env = ctx.op.environment;
  const base = `/api/environments/${encodeURIComponent(env)}`;
  const q = ctx.q;
  const tab = q.tab === "assets" || q.tab === "reviews" ? q.tab : "facts";

  const body = ui.loader(
    () => Promise.all([api.get(`${base}/facts?status=all`), api.get(`${base}/assets?limit=2000`), tab === "reviews" ? api.get(`${base}/reviews`) : []]),
    ([facts, assets, reviews]) => {
      const activeCount = facts.filter((f) => factState(f) === "active").length;
      if (tab === "facts" && q.fact) {
        const fact = facts.find((f) => f.ref === q.fact || f.id === q.fact);
        const close = () => ctx.setQuery({ fact: null });
        if (fact) factDrawer(ctx, env, fact, assets, close);
        else ctx.drawer(ui.drawer({ title: t("state.not_found"), onClose: close, body: ui.note(t("knowledge.fact_missing"), "amber", "warning") }));
      } else if (tab === "assets" && q.asset) {
        const asset = assets.find((a) => a.id === q.asset);
        const close = () => ctx.setQuery({ asset: null });
        if (asset) assetDrawer(ctx, env, asset, facts, close);
        else ctx.drawer(ui.drawer({ title: t("state.not_found"), onClose: close, body: ui.note(t("knowledge.asset_missing"), "amber", "warning") }));
      }
      return [
        ui.tabs([
          { id: "facts", label: t("knowledge.tab_facts"), icon: "note", count: activeCount },
          { id: "assets", label: t("knowledge.tab_assets"), icon: "host", count: assets.length },
          { id: "reviews", label: t("knowledge.tab_reviews"), icon: "finding", count: tab === "reviews" ? reviews.length : undefined },
        ], tab, (id) => ctx.setQuery({ tab: id === "facts" ? null : id, q: null, state: null, kind: null, origin: null, fact: null, asset: null }), t("knowledge.tabs")),
        h("div", { style: { "margin-top": "12px" } }, tab === "facts" ? factsTab(ctx, env, facts, assets) : tab === "assets" ? assetsTab(ctx, env, facts, assets) : reviewsTab(ctx, reviews)),
      ];
    },
    { lines: 10 },
  );

  return [
    ui.viewHead({
      title: t("nav.knowledge"), sub: t("knowledge.sub", { env }), classification: ctx.op.classification,
      kicker: [h("span", { class: "chip" }, icon("environment"), env)],
    }),
    h("div", { style: { "margin-bottom": "12px" } }, ui.note(t("knowledge.context_note"), "", "info")),
    body,
  ];
}
