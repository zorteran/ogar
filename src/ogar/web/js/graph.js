// Hunt graph: a layered drawing of one mission's reasoning.
//   hypotheses -> intents -> observations -> findings / gaps / leads
// The layout is deterministic (column = kind, row = order in the tree), so it does not jump
// when a running mission adds nodes. Nodes are real buttons (keyboard, screen readers); edges
// are SVG paths. No library (ADR-014).

import { h, icon, s } from "./dom.js";
import { t, tk } from "./i18n.js";
import { nodeIcon, nodeText } from "./parts.js";
import * as ui from "./ui.js";

const W = 272;
const H = 62;
const GAP_X = 84;
const GAP_Y = 12;
const PAD = 24;
const TOP = PAD + 22; // room for the column titles
const COLUMN = { hypothesis: 0, intent: 1, observation: 2 };
const RESULT_KINDS = ["finding", "gap", "lead", "detection_candidate", "note", "emulation_result", "detection_feedback"];

const viewState = new Map(); // mission id -> {x, y, k}

function layout(nodes, edges) {
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const kids = new Map();
  const link = (parent, child) => { if (!kids.has(parent)) kids.set(parent, []); kids.get(parent).push(child); };
  const hasParent = new Set();
  for (const e of edges) {
    const src = byId.get(e.src), dst = byId.get(e.dst);
    if (!src || !dst) continue;
    if (e.kind === "spawns" && src.kind === "hypothesis" && dst.kind === "intent") { link(src.id, dst.id); hasParent.add(dst.id); }
    if (e.kind === "yields" && src.kind === "intent" && dst.kind === "observation") { link(src.id, dst.id); hasParent.add(dst.id); }
  }
  const pos = new Map();
  let cursor = TOP;
  const slot = () => { const y = cursor; cursor += H + GAP_Y; return y; };
  const place = (node) => {
    const children = (kids.get(node.id) || []).map((id) => byId.get(id)).filter(Boolean);
    let y;
    if (!children.length) y = slot();
    else {
      const ys = children.map(place);
      y = (ys[0] + ys[ys.length - 1]) / 2;
    }
    pos.set(node.id, { x: PAD + COLUMN[node.kind] * (W + GAP_X), y });
    return y;
  };
  for (const kind of ["hypothesis", "intent", "observation"]) {
    for (const node of nodes) {
      if (node.kind !== kind || pos.has(node.id) || hasParent.has(node.id)) continue;
      place(node);
      cursor += GAP_Y; // a little air between trees
    }
  }
  // result column: as close as possible to what each result came from
  const shortIds = new Map(nodes.map((n) => [n.ref, n.id]));
  const wanted = [];
  for (const node of nodes) {
    if (!RESULT_KINDS.includes(node.kind)) continue;
    const p = node.props || {};
    let sources = [];
    if (node.kind === "finding") sources = p.observation_ids || [];
    else if (p.hypothesis_id) sources = [p.hypothesis_id];
    else if (p.finding_id) sources = [p.finding_id];
    else if (typeof p.source === "string" && p.source.startsWith("intent:")) sources = [shortIds.get(p.source.slice(7))].filter(Boolean);
    if (!sources.length) sources = edges.filter((e) => e.src === node.id || e.dst === node.id).map((e) => (e.src === node.id ? e.dst : e.src));
    const ys = sources.map((id) => pos.get(id)).filter(Boolean).map((q) => q.y);
    wanted.push({ node, y: ys.length ? ys.reduce((a, b) => a + b, 0) / ys.length : Number.MAX_SAFE_INTEGER, sources });
  }
  wanted.sort((a, b) => a.y - b.y);
  let low = TOP;
  for (const item of wanted) {
    const y = Math.max(low, item.y === Number.MAX_SAFE_INTEGER ? low : item.y);
    pos.set(item.node.id, { x: PAD + 3 * (W + GAP_X), y });
    low = y + H + GAP_Y;
  }
  const height = Math.max(cursor, low) + PAD;
  return { pos, width: PAD * 2 + 4 * W + 3 * GAP_X, height, results: wanted };
}

function path(a, b) {
  const x1 = a.x + W, y1 = a.y + H / 2, x2 = b.x, y2 = b.y + H / 2;
  const bend = Math.max(36, (x2 - x1) / 2);
  return `M${x1},${y1} C${x1 + bend},${y1} ${x2 - bend},${y2} ${x2},${y2}`;
}

function nodeBadge(node) {
  const p = node.props || {};
  if (node.kind === "hypothesis") return ui.badge("verdict", p.status);
  if (node.kind === "finding") return ui.severity(p.severity);
  if (node.kind === "gap") return ui.gapBadge(p.missing);
  if (node.kind === "observation") return ui.badge("stance", p.stance);
  if (node.kind === "intent") return ui.badge("intent", p.status);
  if (node.kind === "lead") return ui.badge("lead", p.status);
  return null;
}

/**
 * snapshot: {mission, nodes, edges}; options: {selected (node ref), onSelect(node)}
 */
export function huntGraph(snapshot, options = {}) {
  const nodes = snapshot.nodes;
  if (!nodes.length) return ui.empty(t("graph.empty"), t("graph.empty_detail"), { icon: "graph" });
  const { pos, width, height, results } = layout(nodes, snapshot.edges);
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const selected = nodes.find((n) => n.ref === options.selected) || null;

  // drawn edges: tree edges plus "this result comes from" edges, always left to right
  const drawn = [];
  for (const e of snapshot.edges) {
    const a = byId.get(e.src), b = byId.get(e.dst);
    if (!a || !b || !pos.has(a.id) || !pos.has(b.id)) continue;
    if ((e.kind === "spawns" || e.kind === "yields") && pos.get(a.id).x < pos.get(b.id).x) drawn.push({ from: a.id, to: b.id, kind: e.kind });
  }
  for (const item of results) {
    for (const id of item.sources) {
      if (pos.has(id) && pos.get(id).x < pos.get(item.node.id).x) drawn.push({ from: id, to: item.node.id, kind: item.node.kind === "gap" ? "gap" : "result" });
    }
  }
  // neighbourhood of the selection: everything on a path through it
  const near = new Set();
  if (selected) {
    near.add(selected.id);
    const walk = (id, forward) => {
      for (const e of drawn) {
        const next = forward ? (e.from === id ? e.to : null) : e.to === id ? e.from : null;
        if (next && !near.has(next)) { near.add(next); walk(next, forward); }
      }
    };
    walk(selected.id, true);
    walk(selected.id, false);
    for (const e of drawn) if (e.to === selected.id || e.from === selected.id) { near.add(e.from); near.add(e.to); }
  }

  const svg = s("svg", { class: "graph-edges", width, height, viewBox: `0 0 ${width} ${height}`, "aria-hidden": "true" },
    drawn.map((e) => s("path", { class: ["gedge", `gedge-${e.kind}`, selected ? (near.has(e.from) && near.has(e.to) ? "on" : "dim") : ""].join(" "), d: path(pos.get(e.from), pos.get(e.to)) })));

  const order = [...nodes].sort((a, b) => pos.get(a.id).x - pos.get(b.id).x || pos.get(a.id).y - pos.get(b.id).y);
  const buttons = order.map((node) => {
    const q = pos.get(node.id);
    return h("button", {
      type: "button", class: ["gnode", `gnode-${node.kind}`, selected && !near.has(node.id) ? "dim" : ""],
      style: { left: `${q.x}px`, top: `${q.y}px`, width: `${W}px`, height: `${H}px` },
      "aria-pressed": String(selected ? selected.id === node.id : false),
      "aria-label": `${tk("kind", node.kind)} ${node.ref}: ${nodeText(node)}`,
      dataset: { navItem: "1", fkey: `g-${node.ref}`, ref: node.ref },
      onclick: () => options.onSelect && options.onSelect(node),
    },
      h("span", { class: "gnode-head" }, icon(nodeIcon(node.kind)), h("span", { class: "gnode-kind" }, tk("kind", node.kind)), h("span", { class: "mono faint" }, node.ref), h("span", { class: "spacer" }), nodeBadge(node)),
      h("span", { class: "gnode-text" }, nodeText(node)));
  });

  const key = snapshot.mission.id;
  const state = viewState.get(key) || { x: 0, y: 0, k: 1, fitted: false };
  viewState.set(key, state);
  const titles = [t("graph.col.hypotheses"), t("graph.col.intents"), t("graph.col.observations"), t("graph.col.results")].map((label, i) =>
    h("span", { class: "graph-col", "aria-hidden": "true", style: { left: `${PAD + i * (W + GAP_X)}px`, width: `${W}px` } }, label));
  const canvas = h("div", { class: "graph-canvas", style: { width: `${width}px`, height: `${height}px` } }, svg, titles, buttons);
  const viewport = h("div", { class: "graph-viewport", role: "group", "aria-label": t("graph.label") }, canvas);
  const apply = () => { canvas.style.transform = `translate(${state.x}px, ${state.y}px) scale(${state.k})`; };
  const fit = () => {
    const box = viewport.getBoundingClientRect();
    if (!box.width) return;
    state.k = Math.max(0.8, Math.min(1, box.width / width)); // never shrink text below legibility; pan instead
    state.x = Math.max(0, (box.width - width * state.k) / 2);
    state.y = 0;
    apply();
  };
  const zoom = (factor, cx, cy) => {
    const k = Math.max(0.3, Math.min(1.6, state.k * factor));
    const box = viewport.getBoundingClientRect();
    const px = cx ?? box.width / 2, py = cy ?? box.height / 2;
    state.x = px - ((px - state.x) / state.k) * k;
    state.y = py - ((py - state.y) / state.k) * k;
    state.k = k;
    apply();
  };
  viewport.addEventListener("wheel", (event) => {
    event.preventDefault();
    if (event.ctrlKey || event.metaKey) {
      const box = viewport.getBoundingClientRect();
      zoom(event.deltaY < 0 ? 1.1 : 0.9, event.clientX - box.left, event.clientY - box.top);
    } else {
      state.x -= event.deltaX;
      state.y -= event.deltaY;
      apply();
    }
  }, { passive: false });
  let drag = null;
  viewport.addEventListener("pointerdown", (event) => {
    if (event.target.closest(".gnode")) return;
    drag = { x: event.clientX - state.x, y: event.clientY - state.y };
    viewport.setPointerCapture(event.pointerId);
    viewport.classList.add("dragging");
  });
  viewport.addEventListener("pointermove", (event) => {
    if (!drag) return;
    state.x = event.clientX - drag.x;
    state.y = event.clientY - drag.y;
    apply();
  });
  const drop = () => { drag = null; viewport.classList.remove("dragging"); };
  viewport.addEventListener("pointerup", drop);
  viewport.addEventListener("pointercancel", drop);
  // a node focused from the keyboard must be on screen
  viewport.addEventListener("focusin", (event) => {
    const node = event.target.closest(".gnode");
    if (!node) return;
    viewport.scrollTop = 0;
    viewport.scrollLeft = 0;
    const box = viewport.getBoundingClientRect(), r = node.getBoundingClientRect();
    if (r.top < box.top) state.y += box.top - r.top + 16;
    if (r.bottom > box.bottom) state.y -= r.bottom - box.bottom + 16;
    if (r.left < box.left) state.x += box.left - r.left + 16;
    if (r.right > box.right) state.x -= r.right - box.right + 16;
    apply();
  });
  // bring the selected node into view (the drawer has just taken part of the width)
  const reveal = () => {
    const q = selected ? pos.get(selected.id) : null;
    const box = viewport.getBoundingClientRect();
    if (!q || !box.width) return;
    const left = q.x * state.k + state.x, top = q.y * state.k + state.y;
    if (left < 16 || left + W * state.k > box.width - 16) state.x = box.width / 2 - (q.x + W / 2) * state.k;
    if (top < 16 || top + H * state.k > box.height - 16) state.y = box.height / 2 - (q.y + H / 2) * state.k;
    apply();
  };
  requestAnimationFrame(() => { if (!state.fitted) { state.fitted = true; fit(); } else apply(); reveal(); });

  const legend = h("div", { class: "row wrapping graph-legend" },
    ["hypothesis", "intent", "observation", "finding", "gap", "lead"].map((kind) => h("span", { class: `row gleg gnode-${kind}` }, icon(nodeIcon(kind)), tk("kind", kind))),
    h("span", { class: "row faint" }, s("svg", { width: 28, height: 8, "aria-hidden": "true" }, s("path", { class: "gedge gedge-gap", d: "M0,4 L28,4" })), t("graph.gap_edge")),
    h("span", { class: "spacer" }),
    h("span", { class: "faint topbar-optional" }, t("graph.hint")),
    ui.iconButton("zoomout", t("graph.zoom_out"), { onclick: () => zoom(0.85) }),
    ui.iconButton("zoomin", t("graph.zoom_in"), { onclick: () => zoom(1.18) }),
    ui.iconButton("fit", t("graph.fit"), { onclick: fit }));
  return h("div", { class: "graph" }, legend, viewport);
}
