// OGAR UI - no build step, no external requests (ADR-005).
"use strict";

const $ = (id) => document.getElementById(id);
const state = { operation: null, mission: null, source: null, cy: null, snapshot: null };
const COLORS = {
  hypothesis: "#1f5f8b", intent: "#7a6fb0", observation: "#5f8b6a", finding: "#b3261e",
  lead: "#c48a1b", gap: "#8a8f96", note: "#3a9aa5", detection_candidate: "#a0458f",
  technique: "#444c56", data_source: "#2f7f7a", sensor: "#2f7f7a",
};
const LABELS = {
  hypothesis: "hipoteza", intent: "intencja", observation: "obserwacja", finding: "ustalenie",
  lead: "trop", gap: "luka", note: "notatka", detection_candidate: "detekcja",
  technique: "technika", data_source: "źródło danych", sensor: "sonda",
};
const STATUS = {
  supported: "potwierdzona", refuted: "odrzucona", inconclusive: "nierozstrzygnięta",
  open: "otwarta", testing: "w toku", closed: "zamknięta", running: "w toku", failed: "błąd",
};

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") node.className = v;
    else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
    else if (v !== null && v !== undefined) node.setAttribute(k, v);
  }
  for (const child of children.flat()) {
    if (child === null || child === undefined) continue;
    node.append(child.nodeType ? child : document.createTextNode(String(child)));
  }
  return node;
}

function authHeaders(extra = {}) {
  let token = null;
  try { token = sessionStorage.getItem("ogar-token"); } catch (error) { /* storage unavailable */ }
  return token ? { ...extra, Authorization: `Bearer ${token}` } : extra;
}

async function api(path, options = {}) {
  const send = () => fetch(path, { ...options, headers: authHeaders(options.headers || {}) });
  let response = await send();
  if (response.status === 401) {
    const token = window.prompt("Token dostępu OGAR (ogar user add …):");
    if (token) {
      try { sessionStorage.setItem("ogar-token", token.trim()); } catch (error) { /* ignore */ }
      response = await send();
    }
  }
  if (!response.ok) throw new Error(`${response.status} ${await response.text()}`);
  const type = response.headers.get("content-type") || "";
  return type.includes("json") ? response.json() : response.text();
}

// Server-sent events over fetch (EventSource cannot send an Authorization header).
async function streamEvents(path, onEvent, signal) {
  const response = await fetch(path, { headers: authHeaders({ Accept: "text/event-stream" }), signal });
  if (!response.ok || !response.body) return;
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  for (;;) {
    const { value, done } = await reader.read();
    if (done) return;
    buffer += decoder.decode(value, { stream: true });
    let cut;
    while ((cut = buffer.indexOf("\n\n")) >= 0) {
      const frame = buffer.slice(0, cut);
      buffer = buffer.slice(cut + 2);
      const data = frame.split("\n").find((line) => line.startsWith("data: "));
      if (data) onEvent(JSON.parse(data.slice(6)));
    }
  }
}

function badge(text, cls) { return el("span", { class: `badge ${cls || text}` }, STATUS[text] || text); }
function time(ts) { return new Date(ts).toLocaleTimeString("pl-PL"); }

// ---------------------------------------------------------------- operations and missions

async function loadOperations() {
  const ops = await api("/api/operations");
  const select = $("operation");
  select.replaceChildren(...ops.map((o) => el("option", { value: o.id }, o.name)));
  select.onchange = () => selectOperation(ops.find((o) => o.id === select.value));
  if (ops.length) selectOperation(ops[ops.length - 1]), (select.value = ops[ops.length - 1].id);
}

async function selectOperation(op) {
  state.operation = op;
  const others = Object.entries(op.scope.sources || {}).map(([n, p]) => `${n}: ${p.join(", ")}`);
  $("scope").textContent = `${[op.scope.index_patterns.join(", "), ...others].join(" | ")} · ${op.scope.time_from.slice(0, 16)} – ${op.scope.time_to.slice(0, 16)}`;
  $("classification").textContent = op.classification;
  await loadMissions();
}

async function loadMissions() {
  const missions = await api(`/api/operations/${state.operation.id}/missions`);
  $("missions").replaceChildren(...missions.map((m) =>
    el("li", { class: state.mission === m.id ? "active" : "", onclick: () => openMission(m.id) },
      m.title, el("small", {}, `${STATUS[m.status] || m.status} · ${new Date(m.created_at).toLocaleString("pl-PL")}`))));
}

$("new-mission").addEventListener("submit", async (event) => {
  event.preventDefault();
  const input = $("mission-input");
  const created = await api(`/api/operations/${state.operation.id}/missions`, {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ input_text: input.value }),
  });
  input.value = "";
  await loadMissions();
  openMission(created.id);
});

// ---------------------------------------------------------------- mission view

async function openMission(id) {
  state.mission = id;
  if (state.source) state.source.abort();
  $("empty").hidden = true;
  $("mission").hidden = false;
  $("feed").replaceChildren();
  await refresh();
  await loadMissions();
  state.source = new AbortController();
  let pending = null;
  streamEvents(`/api/missions/${id}/events`, (event) => {
    appendEvent(event);
    clearTimeout(pending);
    pending = setTimeout(refresh, 400);  // one refresh per burst
  }, state.source.signal).catch(() => {});
}

function describe(e) {
  const p = e.payload || {};
  return p.statement || p.title || p.description || p.text || p.outcome || p.summary || p.reason
    || Object.entries(p).map(([k, v]) => `${k}=${v}`).join(" ");
}

function appendEvent(e) {
  const p = e.payload || {};
  const extra = p.verdict ? badge(p.verdict) : p.status ? badge(p.status) : null;
  $("feed").prepend(el("li", {},
    el("span", { class: "muted" }, time(e.ts)),
    el("span", { class: "kind" }, e.kind),
    el("span", { class: "body" }, extra, extra ? " " : "", describe(e), el("span", { class: "muted" }, ` — ${e.actor}`))));
}

async function refresh() {
  if (!state.mission) return;
  const snap = await api(`/api/missions/${state.mission}`);
  state.snapshot = snap;
  $("mission-title").textContent = snap.mission.title;
  $("mission-status").replaceWith(Object.assign(badge(snap.mission.status), { id: "mission-status" }));
  $("mission-tokens").textContent = `tokeny: ${snap.tokens.prompt + snap.tokens.completion}`;
  const byKind = (kind) => snap.nodes.filter((n) => n.kind === kind);
  $("hypotheses").replaceChildren(...byKind("hypothesis").map((h) =>
    el("div", { class: "hyp" }, badge(h.props.status), " ", el("code", {}, h.ref), " ",
      el("span", { class: "muted" }, h.props.technique_ids.join(", ")),
      el("p", {}, h.props.statement),
      h.props.conclusion_reason ? el("p", { class: "muted" }, h.props.conclusion_reason) : null)));
  renderFindings(snap, byKind);
  const active = document.querySelector("#tabs button.active").dataset.tab;
  if (active === "graph") renderGraph(snap);
  if (active === "ledger") renderLedger();
  if (active === "report") renderReport();
  if (active === "actions") renderActions();
}

function renderFindings(snap, byKind) {
  const nodes = Object.fromEntries(snap.nodes.map((n) => [n.id, n]));
  const findings = byKind("finding");
  $("findings").replaceChildren(...(findings.length ? findings.map((f) =>
    el("div", { class: `finding ${f.props.severity}` },
      el("h4", {}, `[${f.props.severity.toUpperCase()}] ${f.props.title}`),
      el("div", {}, f.props.description),
      el("div", { class: "muted" }, `${f.props.technique_ids.join(", ")} · ${f.props.entities.join(", ")} · ${f.created_by}`),
      el("ul", {}, f.props.observation_ids.map((oid) => {
        const o = nodes[oid];
        if (!o) return null;
        return el("li", {}, o.props.text, " ",
          el("a", { href: "#", onclick: (ev) => { ev.preventDefault(); showEvidence(o.props.evidence_ref); selectTab("ledger"); } },
            `dowód ${o.props.evidence_ref.slice(0, 12)}…`));
      })))) : [el("p", { class: "muted" }, "Brak ustaleń.")]));
  $("gaps").replaceChildren(...byKind("gap").map((g) => el("li", {}, g.props.description, el("small", {}, `${g.props.missing} · ${g.props.subject || ""}`))));
  $("leads").replaceChildren(...byKind("lead").map((l) =>
    el("li", {}, badge(l.props.status), " ", l.props.text,
      el("small", {},
        el("a", { href: "#", onclick: (ev) => triage(ev, l.ref, "accepted") }, "akceptuj"), " · ",
        el("a", { href: "#", onclick: (ev) => triage(ev, l.ref, "rejected") }, "odrzuć"),
        l.props.assignee ? ` · ${l.props.assignee}` : ""))));
}

async function triage(event, ref, status) {
  event.preventDefault();
  await api(`/api/missions/${state.mission}/leads/${ref}`, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ status }),
  });
  refresh();
}

$("note-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  await api(`/api/missions/${state.mission}/notes`, {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ text: $("note-text").value, hint: $("note-hint").checked }),
  });
  $("note-text").value = "";
});

// ---------------------------------------------------------------- graph

function renderGraph(snap) {
  const label = (n) => (n.props.statement || n.props.title || n.props.description || n.props.text || n.ref).slice(0, 46);
  const elements = snap.nodes.map((n) => ({ data: { id: n.id, label: `${LABELS[n.kind] || n.kind}\n${label(n)}`, kind: n.kind, raw: n } }));
  const known = new Set(snap.nodes.map((n) => n.id));
  for (const a of snap.anchors) {
    if (!known.has(a.dst)) {
      known.add(a.dst);
      elements.push({ data: { id: a.dst, label: `${LABELS[a.target_kind] || a.target_kind}\n${a.target_label}`, kind: a.target_kind, raw: a } });
    }
    elements.push({ data: { id: `a-${a.src}-${a.dst}-${a.kind}`, source: a.src, target: a.dst, label: a.kind, anchor: 1 } });
  }
  for (const e of snap.edges) {
    if (known.has(e.src) && known.has(e.dst)) elements.push({ data: { id: `e-${e.src}-${e.dst}-${e.kind}`, source: e.src, target: e.dst, label: e.kind } });
  }
  const ink = getComputedStyle(document.body).getPropertyValue("--ink").trim();
  const line = getComputedStyle(document.body).getPropertyValue("--muted").trim();
  if (state.cy) state.cy.destroy();
  state.cy = cytoscape({
    container: $("cy"), elements,
    style: [
      { selector: "node", style: { label: "data(label)", "font-size": 9, "text-wrap": "wrap", "text-max-width": 130, color: ink, "text-valign": "bottom", "text-margin-y": 4, width: 22, height: 22, "background-color": (n) => COLORS[n.data("kind")] || "#888" } },
      { selector: "edge", style: { width: 1.2, "line-color": line, "target-arrow-color": line, "target-arrow-shape": "triangle", "curve-style": "bezier", label: "data(label)", "font-size": 7, color: line, "text-rotation": "autorotate" } },
      { selector: "edge[anchor]", style: { "line-style": "dashed" } },
    ],
    layout: { name: "breadthfirst", directed: true, spacingFactor: 1.15, padding: 20 },
  });
  state.cy.on("tap", "node", (event) => {
    const raw = event.target.data("raw");
    $("node-detail").hidden = false;
    $("node-detail").textContent = JSON.stringify(raw.props ? { kind: raw.kind, ref: raw.ref, created_by: raw.created_by, ...raw.props } : raw, null, 2);
  });
  $("legend").replaceChildren(...Object.entries(LABELS).map(([kind, name]) => el("span", {}, el("i", { style: `background:${COLORS[kind]}` }), name)));
}

// ---------------------------------------------------------------- ledger and evidence

async function renderLedger() {
  const rows = await api(`/api/missions/${state.mission}/ledger`);
  $("ledger").querySelector("tbody").replaceChildren(...rows.map((r) =>
    el("tr", {},
      el("td", {}, el("code", {}, r.ref)),
      el("td", {}, badge(r.status)),
      el("td", {}, r.language),
      el("td", {}, r.hit_count ?? ""),
      el("td", {}, r.duration_ms ?? ""),
      el("td", { class: "q" }, r.query_text, r.reject_reason ? el("small", {}, r.reject_reason) : null),
      el("td", {}, r.evidence_ref ? el("a", { href: "#", onclick: (ev) => { ev.preventDefault(); showEvidence(r.evidence_ref); } }, r.evidence_ref.slice(0, 12)) : ""))));
}

async function showEvidence(sha) {
  const box = $("evidence");
  box.hidden = false;
  box.textContent = "…";
  try {
    const data = await api(`/api/evidence/${sha}?rows=50`);
    const table = el("table", {},
      el("thead", {}, el("tr", {}, data.columns.map((c) => el("th", {}, c)))),
      el("tbody", {}, data.rows.map((row) => el("tr", {}, row.map((cell) => el("td", {}, cell === null ? "" : typeof cell === "object" ? JSON.stringify(cell) : String(cell)))))));
    box.replaceChildren(el("div", {}, `sha256 ${data.sha256} · ${data.total} wierszy (pokazano ${data.rows.length})`), table);
  } catch (error) { box.textContent = String(error); }
}

// ---------------------------------------------------------------- report (tiny Markdown renderer)

function inline(text) {
  const out = [];
  const pattern = /(\*\*([^*]+)\*\*|`([^`]+)`|_([^_]+)_|\[([^\]]+)\]\((https?:[^)\s]+)\))/g;
  let last = 0, m;
  while ((m = pattern.exec(text))) {
    if (m.index > last) out.push(text.slice(last, m.index));
    if (m[2]) out.push(el("strong", {}, m[2]));
    else if (m[3]) out.push(el("code", {}, m[3]));
    else if (m[4]) out.push(el("em", {}, m[4]));
    else out.push(el("a", { href: m[6], target: "_blank", rel: "noopener noreferrer" }, m[5]));
    last = pattern.lastIndex;
  }
  if (last < text.length) out.push(text.slice(last));
  return out;
}

function markdown(md) {
  const root = el("div");
  let list = null, table = null;
  for (const raw of md.split("\n")) {
    const line = raw.trimEnd();
    const heading = /^(#{1,4}) (.*)$/.exec(line);
    const item = /^(\s*)- (.*)$/.exec(line);
    if (line.startsWith("|")) {
      const cells = line.slice(1, -1).split(/(?<!\\)\|/).map((c) => c.trim().replace(/\\\|/g, "|"));
      if (cells.every((c) => /^-+$/.test(c))) continue;
      if (!table) { table = el("table"); root.append(table); table.append(el("tr", {}, cells.map((c) => el("th", {}, inline(c))))); }
      else table.append(el("tr", {}, cells.map((c) => el("td", {}, inline(c)))));
      continue;
    }
    table = null;
    if (item) {
      if (!list) { list = el("ul"); root.append(list); }
      list.append(el("li", { style: `margin-left:${item[1].length * 8}px` }, inline(item[2])));
      continue;
    }
    list = null;
    if (heading) root.append(el(`h${heading[1].length}`, {}, inline(heading[2])));
    else if (line) root.append(el("p", {}, inline(line)));
  }
  return root;
}

async function renderReport() {
  try { $("report").replaceChildren(markdown(await api(`/api/missions/${state.mission}/report`))); }
  catch (error) { $("report").textContent = String(error); }
}

// ---------------------------------------------------------------- approval gate and checklist

async function renderActions() {
  const op = state.operation.id;
  const [actions, status] = await Promise.all([api(`/api/operations/${op}/actions`), api(`/api/operations/${op}/status`)]);
  const decide = async (id, approve) => {
    if (approve && !window.confirm("Zatwierdzić i wykonać tę akcję zapisującą?")) return;
    try {
      await api(`/api/operations/${op}/actions/${id}/decision`, {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ approve }),
      });
    } catch (error) { window.alert(String(error)); }
    renderActions();
  };
  $("actions").replaceChildren(...(actions.length ? actions.slice().reverse().map((a) =>
    el("div", { class: "hyp" }, badge(a.status), " ", el("code", {}, a.kind), " ", a.summary,
      el("p", { class: "muted" }, `wnioskował ${a.requested_by}` + (a.decided_by ? ` · decyzja ${a.decided_by}` : "")),
      a.result ? el("pre", { class: "detail" }, JSON.stringify(a.result, null, 2)) : null,
      a.status === "pending" ? el("p", {},
        el("button", { onclick: () => decide(a.id, true) }, "Approve"), " ",
        el("button", { class: "secondary", onclick: () => decide(a.id, false) }, "Odrzuć")) : null)) :
    [el("p", { class: "muted" }, "Brak akcji. OGAR nie zapisuje niczego bez akceptacji człowieka.")]));
  $("checklist").replaceChildren(...status.phases.map((phase) =>
    el("div", { class: "hyp" },
      el("strong", {}, (phase.key === status.phase ? "▶ " : "") + phase.title),
      el("ul", {}, status.checklist.filter((i) => i.phase === phase.key).map((i) =>
        el("li", {}, `${i.done ? "☑" : "☐"} ${i.text} `, el("span", { class: "muted" }, i.detail)))))));
}

$("chat-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const input = $("chat-text");
  const box = $("chat-reply");
  box.hidden = false;
  box.textContent = "…";
  try {
    const result = await api(`/api/missions/${state.mission}/chat`, {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ message: input.value }),
    });
    box.textContent = [...result.actions.map((a) => `• ${a}`), result.reply].join("\n");
    input.value = "";
  } catch (error) { box.textContent = String(error); }
});

// ---------------------------------------------------------------- tabs

function selectTab(name) {
  for (const button of document.querySelectorAll("#tabs button")) button.classList.toggle("active", button.dataset.tab === name);
  for (const tab of document.querySelectorAll(".tab")) tab.hidden = tab.id !== `tab-${name}`;
  if (name === "graph" && state.snapshot) renderGraph(state.snapshot);
  if (name === "ledger") renderLedger();
  if (name === "report") renderReport();
  if (name === "actions") renderActions();
}
for (const button of document.querySelectorAll("#tabs button")) button.addEventListener("click", () => selectTab(button.dataset.tab));

loadOperations().catch((error) => { $("empty").textContent = `Błąd: ${error}`; });
