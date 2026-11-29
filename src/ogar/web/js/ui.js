// Shared components. Views compose these; they do not invent their own badges, tables or
// colours (docs/UX.md, section 4).

import { ApiError } from "./api.js";
import { emit } from "./bus.js";
import { $, clear, h, icon } from "./dom.js";
import { fmt, has, t, tk } from "./i18n.js";

// ---------------------------------------------------------------- classification

const cls = { levels: [], seen: new Set(), marks: false };

export function setClassificationLevels(levels) {
  cls.levels = levels || [];
}

/** The single switch for every classification mark (strip, badges, table columns): off unless
 *  the instance asks for them (session.classification_marks). */
export function setClassificationMarks(on) {
  cls.marks = Boolean(on);
  paintClassification();
}

export const classificationMarks = () => cls.marks;

export function resetClassification() {
  cls.seen.clear();
  paintClassification();
}

function levelIndex(level) {
  const index = cls.levels.indexOf(level);
  return index < 0 ? cls.levels.length : index; // unknown level: treat as the highest
}

function paintClassification() {
  const bar = $("clsbar");
  if (!bar) return;
  bar.hidden = !cls.marks;
  if (!cls.marks) return;
  const top = [...cls.seen].sort((a, b) => levelIndex(b) - levelIndex(a))[0];
  bar.dataset.level = String(top ? Math.min(levelIndex(top), 3) : 0);
  bar.textContent = top ? top : t("cls.none");
  bar.setAttribute("aria-label", top ? t("cls.bar", { level: top }) : t("cls.none"));
}

/** Classification marker of one object. Also feeds the strip at the top of the page. */
export function classification(level) {
  if (!cls.marks || !level) return null;
  if (!cls.seen.has(level)) {
    cls.seen.add(level);
    paintClassification();
  }
  return h("span", { class: "cls", dataset: { level: String(Math.min(levelIndex(level), 3)) }, title: t("cls.title") }, level);
}

// ---------------------------------------------------------------- semantic badges

const TONES = {
  verdict: {
    supported: ["red", "diamond"],
    refuted: ["green", "circle"],
    inconclusive: ["amber", "half"],
    testing: ["blue", "dots"],
    open: ["grey", "dots"],
    none: ["grey", "dots"],
  },
  qstatus: {
    ok: ["green", "check"],
    error: ["red", "cross"],
    rejected_denylist: ["amber", "blocked"],
    rejected_scope: ["amber", "blocked"],
    rejected_validation: ["amber", "blocked"],
    rejected_budget: ["amber", "blocked"],
  },
  action: {
    pending: ["amber", "clock"],
    approved: ["blue", "check"],
    executed: ["green", "checks"],
    rejected: ["grey", "blocked"],
    failed: ["red", "cross"],
  },
  mission: {
    open: ["blue", "dots"],
    queued: ["blue", "clock"],
    running: ["accent", "play"],
    closed: ["grey", "check"],
    failed: ["red", "cross"],
    interrupted: ["amber", "clock"],
  },
  lead: {
    open: ["blue", "lead"],
    accepted: ["green", "check"],
    rejected: ["grey", "blocked"],
  },
  intent: {
    pending: ["grey", "clock"],
    running: ["blue", "play"],
    done: ["green", "check"],
    failed: ["red", "cross"],
  },
  stance: {
    supports: ["red", "diamond"],
    refutes: ["green", "circle"],
    neutral: ["grey", "dots"],
  },
  emulation: {
    detected: ["green", "check"],
    missed: ["red", "cross"],
    not_run: ["grey", "clock"],
    none: ["grey", "dots"],
  },
  ioc: {
    active: ["red", "diamond"],
    expired: ["grey", "clock"],
    false_positive: ["grey", "blocked"],
  },
  todo: {
    pending: ["grey", "clock"],
    done: ["green", "check"],
    dropped: ["grey", "blocked"],
  },
  review: {
    confirmed: ["red", "diamond"],
    false_positive: ["grey", "blocked"],
    benign: ["blue", "check"],
  },
  bool: {
    true: ["green", "check"],
    false: ["grey", "blocked"],
  },
};

const GAP_ICONS = {
  sensor_visibility: "sensor",
  host_coverage: "host",
  data_source: "database",
  field: "field",
  retention: "retention",
  other: "eyeoff",
};

/** Semantic badge: colour + icon + translated label. badge("verdict", "supported"). */
export function badge(kind, value, label) {
  const [tone, glyph] = (TONES[kind] && TONES[kind][String(value)]) || ["grey", null];
  return h("span", { class: `badge tone-${tone}`, dataset: { kind, value: String(value) } }, glyph ? icon(glyph) : null, label ?? tk(kind, value));
}

/** Status of a mission as shown: a failed mission whose summary starts with "Interrupted" was cut
 *  off by a restart of the process driving it, which is not the same as the agents failing. */
export const missionState = (mission) => (mission.status === "failed" && String(mission.summary || "").startsWith("Interrupted") ? "interrupted" : mission.status);

export function missionBadge(mission) {
  const state = missionState(mission);
  const queued = state === "queued";
  const node = badge("mission", state, queued && mission.queue_position ? t("mission.queued_pos", { n: mission.queue_position }) : undefined);
  if (state === "interrupted") node.title = t("mission.interrupted_title");
  if (queued) node.title = t("mission.queued_title");
  return node;
}

/** Plain badge with an explicit tone. */
export function tag(text, tone = "grey", glyph = null) {
  return h("span", { class: `badge tone-${tone}` }, glyph ? icon(glyph) : null, text);
}

/** A telemetry gap is always violet: "we could not see", never "nothing there". */
export function gapBadge(missing) {
  return h("span", { class: "badge tone-violet", dataset: { kind: "gap", value: missing } }, icon(GAP_ICONS[missing] || "eyeoff"), tk("gap", missing));
}

export function gapIcon(missing) {
  return GAP_ICONS[missing] || "eyeoff";
}

/** Marker for "visibility unknown / incomplete" used on sensors, clusters and ledger rows. */
export function blind(text) {
  return h("span", { class: "badge tone-violet" }, icon("eyeoff"), text);
}

export function severity(value) {
  return h("span", { class: "sev", dataset: { sev: value } }, h("span", { class: "bars", "aria-hidden": "true" }, h("i"), h("i"), h("i"), h("i")), tk("severity", value));
}

export const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"];
export const VERDICT_ORDER = ["supported", "inconclusive", "refuted", "testing", "open"];

export function count(n, alert = false) {
  return h("span", { class: ["count", alert && n > 0 ? "alert" : ""] }, fmt.num(n));
}

export function chip(text, attrs = {}) {
  const tagName = attrs.href ? "a" : attrs.onclick ? "button" : "span";
  return h(tagName, { ...attrs, class: ["chip", attrs.class] }, text);
}

/** Technique id chip linking to the coverage screen of the operation. */
export function technique(id, opName) {
  return h("a", { class: "chip mono", href: `#/o/${encodeURIComponent(opName)}/coverage?t=${encodeURIComponent(id)}`, title: t("technique.open") }, id);
}

/** Monospace identifier; click copies the full value. */
export function ref(short, full) {
  return h("button", { class: "ref", type: "button", title: t("action.copy_value", { value: full || short }), onclick: (event) => { event.stopPropagation(); copy(full || short); } }, short);
}

export function time(value, mode = "short") {
  if (!value) return h("span", { class: "faint" }, "–");
  return h("time", { datetime: fmt.iso(value), title: `${fmt.dt(value)} (${fmt.rel(value)})`, class: "mono" }, mode === "rel" ? fmt.rel(value) : mode === "dt" ? fmt.dt(value) : fmt.short(value));
}

export function actor(value) {
  if (!value) return h("span", { class: "faint" }, "–");
  const [type, ...rest] = String(value).split(":");
  const name = rest.join(":") || type;
  return h("span", { class: "row", style: { gap: "4px", display: "inline-flex" }, title: value }, icon(type === "human" ? "user" : "trace"), h("span", { class: "trunc" }, name));
}

// ---------------------------------------------------------------- buttons and inputs

export function button(label, attrs = {}) {
  const { glyph, kind, ...rest } = attrs;
  return h("button", { type: "button", ...rest, class: ["btn", kind, rest.class] }, glyph ? icon(glyph) : null, label);
}

export function iconButton(glyph, label, attrs = {}) {
  return h("button", { type: "button", title: label, "aria-label": label, ...attrs, class: ["btn ghost icon-only", attrs.class] }, icon(glyph));
}

export function linkButton(label, href, attrs = {}) {
  const { glyph, kind, ...rest } = attrs;
  return h("a", { href, ...rest, class: ["btn", kind, rest.class] }, glyph ? icon(glyph) : null, label);
}

/** http(s) only and never with credentials in the address. */
export function safeUrl(url) {
  try {
    const parsed = new URL(String(url));
    return (parsed.protocol === "http:" || parsed.protocol === "https:") && !parsed.username && !parsed.password;
  } catch {
    return false;
  }
}

/** External link (Kibana, Arkime): new tab, no referrer, marked as leaving OGAR. */
export function external(label, url) {
  if (!safeUrl(url)) return null;
  return h("a", { class: "btn small", href: url, target: "_blank", rel: "noopener noreferrer", title: t("action.opens_new_tab") }, icon("external"), label);
}

/** An archived operation is read-only: the one question every write control asks. */
export const isReadOnly = (op) => Boolean(op && op.archived_at);

function disable(node, reason) {
  node.disabled = true;
  node.setAttribute("aria-disabled", "true");
  node.title = reason;
  return node;
}

/** A write control: visible but disabled with the reason when the role is missing or when the
 *  operation on screen is archived (read-only). ``ignoreArchive`` is for what is not the
 *  operation's own (environment facts, the unarchive button itself). */
export function gated(ctx, role, node, { ignoreArchive = false } = {}) {
  if (!ignoreArchive && isReadOnly(ctx.op)) return disable(node, t("archive.disabled"));
  if (ctx.can(role)) return node;
  return disable(node, t("rbac.needs", { role: tk("role", role) }));
}

/**
 * Menu button ("...") with a small list of actions. ``items``: [{label, glyph, onclick, disabled,
 * title, danger}] (null entries are skipped). The list is placed with fixed coordinates, so a
 * table's own scrolling never clips it; Esc, a click outside, scrolling or Tab close it.
 */
export function menu(label, items, attrs = {}) {
  const entries = items.filter(Boolean);
  const list = h("ul", { class: "menu-list", role: "menu", "aria-label": label });
  list.hidden = true;
  const opener = h("button", { type: "button", class: ["btn ghost icon-only", attrs.class], title: label, "aria-label": label, "aria-haspopup": "menu", "aria-expanded": "false", dataset: attrs.dataset });
  opener.append(icon("dots"));
  const buttons = entries.map((item) => h("button", {
    type: "button", role: "menuitem", class: ["menu-item", item.danger ? "danger" : ""], disabled: item.disabled ? true : null, title: item.title,
    onclick: () => { close(); item.onclick(); },
  }, item.glyph ? icon(item.glyph) : null, item.label));
  for (const button of buttons) list.append(h("li", { role: "none" }, button));
  const enabled = () => buttons.filter((b) => !b.disabled);
  const outside = (event) => { if (!list.contains(event.target) && !opener.contains(event.target)) close(); };
  function close(refocus = false) {
    if (list.hidden) return;
    list.hidden = true;
    opener.setAttribute("aria-expanded", "false");
    document.removeEventListener("mousedown", outside, true);
    window.removeEventListener("scroll", closeQuietly, true);
    window.removeEventListener("resize", closeQuietly);
    if (refocus === true) opener.focus();
  }
  function closeQuietly() { close(false); }
  function open() {
    list.hidden = false;
    opener.setAttribute("aria-expanded", "true");
    const box = opener.getBoundingClientRect();
    const height = list.offsetHeight;
    const below = box.bottom + 4 + height <= window.innerHeight;
    list.style.setProperty("top", `${Math.max(4, below ? box.bottom + 4 : box.top - 4 - height)}px`);
    list.style.setProperty("left", `${Math.max(4, box.right - list.offsetWidth)}px`);
    document.addEventListener("mousedown", outside, true);
    window.addEventListener("scroll", closeQuietly, true);
    window.addEventListener("resize", closeQuietly);
    (enabled()[0] || opener).focus();
  }
  opener.addEventListener("click", (event) => { event.stopPropagation(); if (list.hidden) open(); else close(true); });
  opener.addEventListener("keydown", (event) => { if (event.key === "ArrowDown" && list.hidden) { event.preventDefault(); open(); } });
  list.addEventListener("keydown", (event) => {
    const live = enabled();
    const at = live.indexOf(document.activeElement);
    if (event.key === "Escape") { event.preventDefault(); event.stopPropagation(); close(true); }
    else if (event.key === "Tab") close();
    else if (event.key === "ArrowDown") { event.preventDefault(); live[(at + 1) % live.length].focus(); }
    else if (event.key === "ArrowUp") { event.preventDefault(); live[(at - 1 + live.length) % live.length].focus(); }
  });
  return h("span", { class: "menu" }, opener, list);
}

export function field(label, control, help) {
  const id = control.id || `f-${Math.random().toString(36).slice(2, 9)}`;
  control.id = id;
  return h("div", { class: "field" }, h("label", { for: id }, label), control, help ? h("span", { class: "help" }, help) : null);
}

let controlSeq = 0;

/** Text a control shows, skipping decorative icons. A nested field contributes its value, so a
 *  radio that reads "last 24 hours" is named that, not a shorter phrase passed beside it. */
function shownText(node) {
  if (!node) return "";
  if (node.nodeType === Node.TEXT_NODE) return node.textContent || "";
  if (node.nodeType !== Node.ELEMENT_NODE || node.getAttribute("aria-hidden") === "true") return "";
  if (node.matches("input, textarea")) return ` ${node.value || ""} `;
  if (node.matches("select")) {
    const option = node.selectedOptions && node.selectedOptions[0];
    return option ? ` ${option.textContent || ""} ` : "";
  }
  let text = "";
  for (const child of node.childNodes) text += shownText(child);
  return text;
}

/** Checkbox (or radio: ``type: "radio"``) whose accessible name is the text the user sees.
 *  ``ariaLabel`` is only the fallback when that text is empty. */
export function check(label, attrs = {}) {
  const { ariaLabel, class: extra, style, type = "checkbox", ...rest } = attrs;
  controlSeq += 1;
  const id = rest.id || `ctl-${controlSeq}`;
  const labelNode = typeof label === "string" ? h("span", {}, label) : label;
  const input = h("input", { ...rest, id, type });
  const nameIt = () => {
    const visible = shownText(labelNode).replace(/\s+/g, " ").trim();
    const name = visible || (ariaLabel ? String(ariaLabel) : "");
    if (name) input.setAttribute("aria-label", name);
    else input.removeAttribute("aria-label");
  };
  nameIt();
  labelNode.addEventListener("input", nameIt);
  return h("label", { class: ["check", extra], style, for: id }, input, labelNode);
}

export function segmented(options, value, onChange, label) {
  return h("div", { class: "seg", role: "group", "aria-label": label },
    options.map((option) => h("button", { type: "button", "aria-pressed": String(option.value === value), onclick: () => onChange(option.value) }, option.icon ? icon(option.icon) : null, option.label, option.count !== undefined ? count(option.count) : null)));
}

export function select(options, value, onChange, attrs = {}) {
  const node = h("select", { class: "select", ...attrs, onchange: (event) => onChange(event.target.value) },
    options.map((option) => h("option", { value: option.value, selected: option.value === value }, option.label)));
  node.value = value ?? "";
  return node;
}

/** Filter box of a screen: "/" focuses it; Enter or a pause applies the value. */
export function search(value, onChange, placeholder) {
  let timer = null;
  const node = h("input", {
    class: "input search", type: "search", value: value || "", placeholder: placeholder || t("action.filter"),
    "aria-label": placeholder || t("action.filter"), dataset: { filter: "1", fkey: "filter" }, spellcheck: "false", autocomplete: "off",
    oninput: (event) => { clearTimeout(timer); timer = setTimeout(() => onChange(event.target.value.trim()), 350); },
    onkeydown: (event) => { if (event.key === "Enter") { clearTimeout(timer); onChange(event.target.value.trim()); } },
  });
  return node;
}

// ---------------------------------------------------------------- layout pieces

export function viewHead({ title, sub, kicker, actions, classification: level }) {
  return h("header", { class: "view-head" },
    h("div", { class: "grow" }, kicker ? h("div", { class: "row wrapping faint", style: { "margin-bottom": "2px" } }, kicker) : null, h("h1", {}, title), sub ? h("div", { class: "sub" }, sub) : null),
    h("div", { class: "row wrapping" }, actions, classification(level),
      // the shell opens the side panel with the help of whatever screen is on (help.js)
      iconButton("help", t("help.screen_btn"), { onclick: () => emit("help", { shortcuts: false }), dataset: { help: "screen" } })));
}

export function section(title, body, extra) {
  return h("section", { class: "section" }, h("div", { class: "section-head" }, h("h2", {}, title), extra), body);
}

export function panel(title, body, extra, attrs = {}) {
  return h("section", { ...attrs, class: ["panel", attrs.class] }, title ? h("div", { class: "section-head" }, h("h2", {}, title), h("span", { class: "spacer" }), extra) : null, body);
}

export function kv(pairs) {
  return h("dl", { class: "kv" }, pairs.filter(Boolean).filter(([, value]) => value !== null && value !== undefined && value !== "").map(([label, value]) => [h("dt", {}, label), h("dd", {}, value)]));
}

export function stat(label, value, attrs = {}) {
  const { href, tone, ...rest } = attrs;
  return h(href ? "a" : "div", { class: "stat", href, ...rest }, h("span", { class: ["stat-value", tone ? `fg-${tone}` : ""] }, value), h("span", { class: "stat-label" }, label));
}

/** Segmented bar with a legend. parts: [{label, value, tone, href, icon}] */
export function stackbar(parts, emptyLabel) {
  const total = parts.reduce((sum, part) => sum + part.value, 0);
  if (!total) return h("div", { class: "faint" }, emptyLabel || t("state.none"));
  return h("div", {},
    h("div", { class: "stackbar", role: "img", "aria-label": parts.filter((p) => p.value).map((p) => `${p.label}: ${p.value}`).join(", ") },
      parts.filter((part) => part.value).map((part) => h("i", { class: `fg-${part.tone}`, style: { flex: `${part.value} 0 0` } }))),
    h("div", { class: "legend" }, parts.filter((part) => part.value).map((part) =>
      h(part.href ? "a" : "span", { class: "item", href: part.href }, h("span", { class: `fg-${part.tone}`, style: { display: "inline-flex" } }, icon(part.icon || "circle")), part.label, h("b", {}, fmt.num(part.value))))));
}

export function meter(ratio, tone = "green") {
  return h("span", { class: `meter fg-${tone}`, role: "img", "aria-label": fmt.pct(ratio) }, h("i", { style: { width: `${Math.round(Math.max(0, Math.min(1, ratio)) * 100)}%` } }));
}

export function tabs(items, active, onSelect, label) {
  return h("div", { class: "tabs", role: "tablist", "aria-label": label },
    items.map((item, index) => h("button", {
      class: "tab", type: "button", role: "tab", "aria-selected": String(item.id === active), tabindex: item.id === active ? "0" : "-1",
      title: item.title, dataset: { tab: item.id, fkey: `tab-${item.id}` }, onclick: () => onSelect(item.id),
    }, item.icon ? icon(item.icon) : null, item.label, item.count !== undefined && item.count !== null ? count(item.count, item.alert) : null, h("kbd", { class: "topbar-optional" }, String(index + 1)))));
}

// ---------------------------------------------------------------- code and JSON

export async function copy(text) {
  try {
    await navigator.clipboard.writeText(String(text));
    toast(t("state.copied"));
  } catch {
    toast(t("state.copy_failed"), "error");
  }
}

export function code(text, attrs = {}) {
  const value = text === null || text === undefined ? "" : String(text);
  return h("div", { class: ["code", attrs.nowrap ? "nowrap" : ""] },
    h("pre", { tabindex: "0", "aria-label": attrs.label }, value),
    h("button", { class: "btn small copy", type: "button", onclick: () => copy(value) }, icon("copy"), t("action.copy")));
}

export function json(value, attrs = {}) {
  return code(JSON.stringify(value, null, 2), { nowrap: true, ...attrs });
}

// ---------------------------------------------------------------- states

export function empty(title, text, attrs = {}) {
  return h("div", { class: ["empty", attrs.compact ? "compact" : ""] }, icon(attrs.icon || "info"), h("strong", {}, title), text ? h("p", {}, text) : null,
    attrs.command ? h("code", { class: "chip mono" }, attrs.command) : null, attrs.action || null);
}

/** Readable text of a failure: the translation of its API ``code`` when the UI has one, else the
 *  server's own ``detail``. Never the raw request path. */
export function errorText(error) {
  if (error instanceof ApiError && error.status === 0) return t("state.offline_detail");
  if (error && error.code && has(`err.${error.code}`)) return t(`err.${error.code}`);
  return (error && (error.detail || error.message)) || String(error);
}

export function errorBox(error, retry) {
  const offline = error instanceof ApiError && error.status === 0;
  const title = offline ? t("state.offline") : error instanceof ApiError ? t("state.error_status", { status: error.status }) : t("state.error");
  return h("div", { class: "errorbox", role: "alert" }, icon("warning"),
    h("div", { class: "grow" }, h("strong", {}, title), h("div", { class: "muted wrap" }, errorText(error))),
    retry ? button(t("action.retry"), { glyph: "refresh", onclick: retry }) : null);
}

/** Small activity indicator with a label, for work that takes seconds (probes). */
export function spinner(text) {
  return h("span", { class: "row muted", role: "status" }, h("i", { class: "spinner", "aria-hidden": "true" }), text || t("state.loading"));
}

export function skeleton(lines = 4) {
  return h("div", { class: "skeleton", "aria-busy": "true", "aria-label": t("state.loading") }, Array.from({ length: lines }, () => h("i")));
}

export function note(text, tone = "", glyph = "info") {
  return h("div", { class: ["note", tone] }, icon(glyph), h("div", { class: "grow wrap" }, text));
}

/** Render a promise: skeleton, then content, or an error with retry. The error of one panel
 *  never takes the rest of the screen with it. */
export function loader(load, render, attrs = {}) {
  const box = h("div", { class: attrs.class });
  const run = () => {
    clear(box, skeleton(attrs.lines || 4));
    Promise.resolve()
      .then(load)
      .then((data) => clear(box, render(data)))
      .catch((error) => {
        if (attrs.onError) {
          const alt = attrs.onError(error);
          if (alt) return clear(box, alt);
        }
        console.error(error);
        return clear(box, errorBox(error, run));
      });
  };
  run();
  return box;
}

// ---------------------------------------------------------------- tables

/**
 * Data table with keyboard rows (j/k/Enter via the shell) and client-side sorting.
 * columns: [{label, render(row), cls, sort(row), title}]
 * options: {key(row), selected, onOpen(row), empty, label, rowAttrs(row)}
 */
export function table(columns, rows, options = {}) {
  if (!rows.length) return options.empty || empty(t("state.no_rows"), null, { compact: true });
  const sortState = { index: -1, dir: 1 };
  const tbody = h("tbody");
  const paint = () => {
    let ordered = rows;
    if (sortState.index >= 0) {
      const get = columns[sortState.index].sort;
      ordered = [...rows].sort((a, b) => {
        const x = get(a), y = get(b);
        if (x === y) return 0;
        if (x === null || x === undefined) return 1;
        if (y === null || y === undefined) return -1;
        return (x > y ? 1 : -1) * sortState.dir;
      });
    }
    clear(tbody, ordered.map((row) => {
      const key = options.key ? options.key(row) : null;
      const open = options.onOpen ? () => options.onOpen(row) : null;
      return h("tr", {
        ...(options.rowAttrs ? options.rowAttrs(row) : {}),
        "aria-selected": key !== null && key === options.selected ? "true" : null,
        tabindex: open ? "-1" : null, dataset: open ? { navItem: "1", fkey: key ? `row-${key}` : null } : {},
        onclick: open ? (event) => { if (!event.target.closest("a,button,input,select")) open(); } : null,
      }, columns.map((column) => h("td", { class: column.cls }, column.render(row))));
    }));
  };
  const head = h("thead", {}, h("tr", {}, columns.map((column, index) => {
    if (!column.sort) return h("th", { class: column.cls, scope: "col", title: column.title }, column.label);
    const th = h("th", { class: column.cls, scope: "col", title: column.title, "aria-sort": "none" });
    th.append(h("button", { type: "button", onclick: () => {
      sortState.dir = sortState.index === index ? -sortState.dir : 1;
      sortState.index = index;
      for (const other of head.querySelectorAll("th[aria-sort]")) other.setAttribute("aria-sort", "none");
      th.setAttribute("aria-sort", sortState.dir > 0 ? "ascending" : "descending");
      paint();
    } }, column.label, h("span", { class: "faint", "aria-hidden": "true" }, "↕")));
    return th;
  })));
  paint();
  return h("div", { class: "table-wrap" }, h("table", { class: "data", "aria-label": options.label }, head, tbody));
}

/** Small bordered table for raw rows (evidence preview): every cell is text. */
export function plainTable(columns, rows) {
  const cell = (value) => (value === null || value === undefined ? "" : typeof value === "object" ? JSON.stringify(value) : String(value));
  return h("div", { style: { overflow: "auto", "max-height": "420px" } }, h("table", { class: "plain mono" },
    h("thead", {}, h("tr", {}, columns.map((c) => h("th", { scope: "col" }, c)))),
    h("tbody", {}, rows.map((row) => h("tr", {}, row.map((value) => { const text = cell(value); return h("td", { title: text.length > 40 ? text : null }, text); }))))));
}

// ---------------------------------------------------------------- drawer, dialog, toast

/** Content for the right-hand drawer (the shell places it: ctx.drawer(ui.drawer({...}))). */
export function drawer({ title, kicker, classification: level, onClose, body, actions }) {
  return [
    h("div", { class: "drawer-head" },
      h("div", { class: "grow" }, kicker ? h("div", { class: "row wrapping", style: { "margin-bottom": "4px" } }, kicker) : null, h("h2", { id: "drawer-title", tabindex: "-1" }, title)),
      classification(level),
      iconButton("close", t("action.close"), { onclick: onClose, dataset: { drawerClose: "1" } })),
    h("div", { class: "drawer-body" }, body),
    actions ? h("div", { class: "dialog-foot" }, actions) : null,
  ];
}

let restoreFocus = null;
let topDialog = null; // {close, keep} of the dialog on screen

export function closeDialog() {
  const host = $("overlays");
  if (!host.firstChild) return false;
  clear(host);
  topDialog = null;
  if (restoreFocus && document.contains(restoreFocus)) restoreFocus.focus();
  restoreFocus = null;
  return true;
}

export const dialogOpen = () => Boolean($("overlays").firstChild);

/** Close the dialog on screen the way its own close button does (its ``onClose`` runs, so a
 *  pending confirm resolves). Used by Escape from anywhere and by route changes; a dialog opened
 *  with ``keep`` (the sign-in) survives a route change. */
export function dismissDialog({ route = false } = {}) {
  if (!topDialog || (route && topDialog.keep)) return false;
  topDialog.close();
  return true;
}

/** Modal dialog with a focus trap. Esc closes it from anywhere; a click on the backdrop closes
 *  it only while the user has entered nothing (a stray click must not discard a filled form). */
export function dialog({ title, body, actions, wide, side = false, onClose, node, keep = false }) {
  restoreFocus = document.activeElement;
  let touched = false;
  const close = () => { closeDialog(); if (onClose) onClose(); };
  const box = node || h("div", { class: ["dialog", wide ? "wide" : "", side ? "side" : ""], role: "dialog", "aria-modal": "true", "aria-labelledby": "dialog-title", tabindex: side ? "-1" : null },
    h("div", { class: "dialog-head" }, h("h2", { id: "dialog-title", class: "grow" }, title), iconButton("close", t("action.close"), { onclick: close })),
    h("div", { class: "dialog-body" }, body),
    actions ? h("div", { class: "dialog-foot" }, actions) : null);
  if (!node) for (const type of ["input", "change"]) box.addEventListener(type, () => { touched = true; });
  const backdrop = h("div", { class: ["backdrop", side ? "side" : ""], onmousedown: (event) => { if (event.target === backdrop && !touched) close(); },
    onkeydown: (event) => {
      if (event.key === "Escape") { event.stopPropagation(); close(); return; }
      if (event.key !== "Tab") return;
      const focusable = [...box.querySelectorAll("a[href],button:not(:disabled),input,select,textarea,[tabindex='0']")];
      if (!focusable.length) return;
      const first = focusable[0], last = focusable[focusable.length - 1];
      if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus(); }
      else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus(); }
    } }, box);
  clear($("overlays"), backdrop);
  topDialog = { close, keep };
  const target =box.querySelector("[autofocus]") || box.querySelector("input,textarea,select,button.btn:not(.ghost)") || box;
  target.focus();
  return { close, box };
}

/** Confirmation for writes. Focus starts on Cancel: Enter alone never confirms. */
export function confirm({ title, body, confirmLabel, tone }) {
  return new Promise((resolve) => {
    let done = false;
    const finish = (value) => { if (done) return; done = true; closeDialog(); resolve(value); };
    dialog({
      title, body, wide: true, onClose: () => finish(false),
      actions: [
        button(t("action.cancel"), { autofocus: true, onclick: () => finish(false) }),
        button(confirmLabel, { kind: tone === "danger" ? "danger" : "primary", onclick: () => finish(true) }),
      ],
    });
  });
}

export function toast(text, tone = "") {
  emit("toast", { text, tone });
}

/** Download text produced in the page (a report, a layer) as a file. */
export function saveText(filename, text, type = "text/plain") {
  const url = URL.createObjectURL(new Blob([text], { type: `${type};charset=utf-8` }));
  const link = h("a", { href: url, download: filename });
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function saveBlob(filename, blob) {
  const url = URL.createObjectURL(blob);
  const link = h("a", { href: url, download: filename });
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
