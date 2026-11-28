// OGAR UI shell: boot, routing, top bar, navigation rail, command palette, keyboard, live
// subscriptions. No build step, no external requests (ADR-014).

import * as api from "./api.js";
import * as archive from "./archive.js";
import { on } from "./bus.js";
import { $, clear, h, icon } from "./dom.js";
import { fmt, lang, setLang, setTimeZone, t, timeZone, tk } from "./i18n.js";
import * as help from "./help.js";
import * as jobs from "./jobs.js";
import * as prefs from "./prefs.js";
import * as router from "./router.js";
import * as tour from "./tour.js";
import * as ui from "./ui.js";
import * as operationsView from "./views/operations.js";
import * as dashboardView from "./views/dashboard.js";
import { newCount } from "./alerts.js";
import * as alertsView from "./views/alerts.js";
import * as missionsView from "./views/missions.js";
import * as missionView from "./views/mission.js";
import * as ledgerView from "./views/ledger.js";
import * as actionsView from "./views/actions.js";
import * as detectionsView from "./views/detections.js";
import * as coverageView from "./views/coverage.js";
import * as environmentView from "./views/environment.js";
import * as knowledgeView from "./views/knowledge.js";
import * as intelView from "./views/intel.js";
import * as reportsView from "./views/reports.js";
import * as qualityView from "./views/quality.js";
import * as sourcesView from "./views/sources.js";

const ROLES = ["viewer", "analyst", "lead", "admin"];

// The shell keeps every operation, archived ones too (an archived operation still opens, read-only);
// the switcher and the list decide what to show.
const OPS_URL = "/api/operations?archived=all";

// Screens of an operation: id = path segment and i18n key, key = second key of "g <key>".
const SCREENS = [
  { id: "dashboard", icon: "dashboard", key: "d" },
  { id: "missions", icon: "missions", key: "m" },
  { id: "alerts", icon: "alerts", key: "w" },
  { id: "ledger", icon: "ledger", key: "l" },
  { id: "actions", icon: "actions", key: "a" },
  { id: "detections", icon: "detections", key: "t" },
  { id: "coverage", icon: "coverage", key: "c" },
  { id: "environment", icon: "environment", key: "e" },
  { id: "knowledge", icon: "knowledge", key: "k" },
  { id: "intel", icon: "intel", key: "i" },
  { id: "reports", icon: "reports", key: "r" },
  { id: "quality", icon: "quality", key: "q" },
];

// Every screen is loaded up front: once the page is open, losing the server must not take
// navigation with it (the offline banner covers data, the modules are already here).
const VIEWS = {
  operations: operationsView,
  sources: sourcesView,
  dashboard: dashboardView,
  missions: missionsView,
  alerts: alertsView,
  mission: missionView,
  ledger: ledgerView,
  actions: actionsView,
  detections: detectionsView,
  coverage: coverageView,
  environment: environmentView,
  knowledge: knowledgeView,
  intel: intelView,
  reports: reportsView,
  quality: qualityView,
};

const app = {
  session: null,
  ops: [],
  token: 0,
  lastPath: null,
  drawerSet: false,
  crumb: null,
  subs: new Map(), // key -> stop()
  wanted: new Set(),
  railMin: false,
};

// ---------------------------------------------------------------- preferences

const pref = prefs.read;
const setPref = prefs.write;

function applyTheme(theme) {
  document.documentElement.dataset.theme = theme;
}

function toggleTheme() {
  const next = document.documentElement.dataset.theme === "light" ? "dark" : "light";
  applyTheme(next);
  setPref("theme", next);
  render();
}

/** UTC <-> the browser's local zone. A datetime typed in an open dialog would change meaning, so
 *  open dialogs are closed first. */
function toggleTz() {
  ui.dismissDialog();
  const next = timeZone() === "utc" ? "local" : "utc";
  setTimeZone(next);
  setPref("tz", next);
  render();
}

async function toggleLang() {
  const next = lang() === "pl" ? "en" : "pl";
  await setLang(next);
  setPref("lang", next);
  render();
}

// ---------------------------------------------------------------- routing

function resolve() {
  const { path, query } = router.parse();
  if (path[0] === "sources") return { screen: "sources", path, query, op: null };
  if (path[0] !== "o" || !path[1]) return { screen: "operations", path, query, op: null };
  const op = app.ops.find((o) => o.name === path[1]) || null;
  if (path[2] === "m" && path[3]) return { screen: "mission", path, query, op, opName: path[1], missionId: path[3] };
  const screen = path[2] || "dashboard";
  return { screen: screen in VIEWS && screen !== "operations" && screen !== "sources" && screen !== "mission" ? screen : "unknown", path, query, op, opName: path[1] };
}

function context(route) {
  const opName = route.op ? route.op.name : route.opName;
  const token = app.token;
  const current = () => token === app.token;
  return {
    session: app.session,
    ops: app.ops,
    op: route.op,
    route,
    q: route.query,
    can: (role) => ROLES.indexOf(app.session.role) >= ROLES.indexOf(role),
    /** Address of a screen of the current operation. */
    href: (screen, query) => router.href(["o", opName, screen === "dashboard" ? null : screen], query),
    hrefMission: (id, query) => router.href(["o", opName, "m", id], query),
    hrefWith: router.hrefWith,
    go: router.go,
    setQuery: (patch, replace = true) => router.patchQuery(patch, replace),
    rerender: () => { if (current()) render(); },
    /** Drop cached GETs under a prefix and draw again (after a write or a live event). */
    // not guarded by current(): a write confirmed in a dialog outlives the render that opened it
    refresh: (prefix = "/api/") => { api.invalidate(prefix); render(); },
    /** Operations changed (created, scope changed): reload the list the shell keeps, then draw again. */
    reload: async () => {
      api.invalidate("/api/");
      app.ops = await api.get(OPS_URL, 0);
      render();
    },
    drawer: (content) => {
      if (!current()) return;
      app.drawerSet = true;
      clear($("drawer"), content);
    },
    crumb: (text) => { if (current()) { app.crumb = text; paintCrumbs(route); } },
    /** Keep a live subscription while views keep asking for it: start(signal). */
    live: (key, start) => {
      app.wanted.add(key);
      if (app.subs.has(key)) return;
      const controller = new AbortController();
      app.subs.set(key, () => controller.abort());
      start(controller.signal);
      paintLive();
    },
    /** Poll while the view stays on screen and the tab is visible. */
    poll: (key, seconds, fn) => {
      app.wanted.add(key);
      if (app.subs.has(key)) return;
      const timer = setInterval(() => { if (!document.hidden && !api.isOffline()) fn(); }, seconds * 1000);
      app.subs.set(key, () => clearInterval(timer));
      paintLive();
    },
    toast: ui.toast,
  };
}

function sweepSubscriptions() {
  for (const [key, stop] of [...app.subs]) {
    if (!app.wanted.has(key)) {
      stop();
      app.subs.delete(key);
    }
  }
  paintLive();
}

function paintLive() {
  const node = $("live");
  if (!node) return;
  const live = app.subs.size > 0;
  node.classList.toggle("on", live);
  node.textContent = live ? t("live.on") : t("live.off");
  node.title = live ? t("live.on_title") : t("live.off_title");
}

function render() {
  const token = ++app.token;
  const route = resolve();
  const pathKey = route.path.join("/");
  const samePath = pathKey === app.lastPath;
  const main = $("main");
  const scroll = samePath ? main.scrollTop : 0;
  const focusKey = document.activeElement && document.activeElement.dataset ? document.activeElement.dataset.fkey : null;
  if (!samePath) {
    ui.resetClassification();
    app.crumb = null;
  }
  app.lastPath = pathKey;
  app.drawerSet = false;
  app.wanted = new Set();
  document.title = route.op ? `${route.op.name} · OGAR` : route.screen === "sources" ? `${t("nav.sources")} · OGAR` : "OGAR";
  $("app").classList.toggle("no-rail", route.screen === "operations" || route.screen === "sources");
  jobs.watch(route.op);
  paintTopbar(route);
  paintRail(route);

  const ctx = context(route);
  let node;
  let banner = null;
  try {
    if (route.screen === "unknown") {
      node = ui.empty(t("state.not_found"), t("state.not_found_detail"), { icon: "warning", action: ui.linkButton(t("nav.operations"), "#/") });
    } else if (route.screen !== "operations" && route.screen !== "sources" && !route.op) {
      node = ui.empty(t("state.no_operation", { name: route.opName }), t("state.no_operation_detail"), { icon: "warning", action: ui.linkButton(t("nav.operations"), "#/") });
    } else {
      node = VIEWS[route.screen].view(ctx);
      banner = archive.banner(ctx); // "archived, read-only" on every screen of an archived operation
    }
  } catch (error) {
    console.error(error);
    node = ui.errorBox(error, render);
  }
  if (token !== app.token) return;
  clear(main, banner, node);
  setTimeout(() => {
    if (token !== app.token) return;
    if (!app.drawerSet) clear($("drawer"));
    sweepSubscriptions();
    main.scrollTop = scroll;
    if (focusKey) restoreFocus(focusKey);
    else if (!samePath) main.focus({ preventScroll: true });
    tour.maybeStart(route);
    tour.refresh();
  }, 0);
}

function restoreFocus(key) {
  const node = document.querySelector(`[data-fkey="${CSS.escape(key)}"]`);
  if (!node || node === document.activeElement) return;
  node.focus({ preventScroll: true });
  if (node.tagName === "INPUT" && node.type !== "checkbox") {
    const end = node.value.length;
    try { node.setSelectionRange(end, end); } catch { /* not a text input */ }
  }
}

// ---------------------------------------------------------------- top bar and rail

function paintCrumbs(route) {
  const box = $("crumbs");
  if (!box) return;
  const parts = [];
  if (route.screen === "sources") {
    parts.push(h("span", { class: "sep", "aria-hidden": "true" }, "/"), h("span", { class: "here" }, t("nav.sources")));
  } else if (route.op) {
    const screen = route.screen === "mission" ? "missions" : route.screen;
    parts.push(h("span", { class: "sep", "aria-hidden": "true" }, "/"));
    if (route.screen === "mission" || app.crumb) {
      parts.push(h("a", { class: "optional", href: router.href(["o", route.op.name, screen === "dashboard" ? null : screen]) }, tk("nav", screen)));
      parts.push(h("span", { class: "sep optional", "aria-hidden": "true" }, "/"));
      parts.push(h("span", { class: "here" }, app.crumb || "…"));
    } else {
      parts.push(h("span", { class: "here" }, tk("nav", screen)));
    }
  }
  clear(box, parts);
}

function paintTopbar(route) {
  const opSelect = app.ops.length
    ? h("select", {
        class: "select", "aria-label": t("nav.operation"), title: t("nav.operation"), style: { "max-width": "220px" }, dataset: { tour: "opswitch" },
        onchange: (event) => { if (event.target.value) router.go(["o", event.target.value]); else router.go([]); },
      },
      h("option", { value: "" }, t("nav.all_operations")),
      // active operations, plus the one on screen when it is archived
      app.ops.filter((o) => !o.archived_at || (route.op && o.id === route.op.id)).map((o) => h("option", { value: o.name, selected: route.op && o.id === route.op.id }, o.archived_at ? `${o.name} · ${t("ops.archived")}` : o.name)))
    : null;
  if (opSelect) opSelect.value = route.op ? route.op.name : "";
  const role = app.session.role;
  clear($("topbar"),
    h("a", { class: "brand", href: "#/", title: t("nav.operations") },
      h("img", { class: "logo-dark", src: "/static/logo-mark.svg", alt: "" }), h("img", { class: "logo-light", src: "/static/logo-mark-light.svg", alt: "" }), "OGAR"),
    opSelect,
    h("nav", { class: "crumbs grow", id: "crumbs", "aria-label": t("nav.breadcrumb") }),
    route.op ? jobs.chip() : null,
    app.session.auth_mode === "none" ? h("span", { class: "chip warn", title: t("session.no_auth_title") }, icon("warning"), h("span", {}, t("session.no_auth"))) : null,
    h("span", { class: "live", id: "live", role: "status" }),
    h("a", { class: "btn", href: router.href(["sources"]), title: `${t("nav.sources")} (g s)`, "aria-current": route.screen === "sources" ? "page" : null }, icon("database"), h("span", { class: "topbar-optional" }, t("nav.sources"))),
    h("button", { class: "btn", type: "button", onclick: openPalette, title: t("palette.title") }, icon("search"), h("span", { class: "topbar-optional" }, t("palette.open")), h("kbd", {}, "Ctrl K")),
    ui.iconButton("lang", t("prefs.lang", { lang: lang() === "pl" ? "English" : "polski" }), { onclick: toggleLang }),
    h("button", { class: "btn mono", type: "button", onclick: toggleTz, "aria-pressed": String(timeZone() === "local"), title: t(timeZone() === "utc" ? "prefs.tz_to_local" : "prefs.tz_to_utc"), "aria-label": t("prefs.tz", { zone: fmt.zone() }) }, h("span", { class: "topbar-optional" }, icon("clock")), fmt.zone()),
    ui.iconButton(document.documentElement.dataset.theme === "light" ? "moon" : "sun", t("prefs.theme"), { onclick: toggleTheme }),
    ui.iconButton("help", t("help.open_btn"), { onclick: () => openHelp(), dataset: { tour: "help" } }),
    h("span", { class: "chip topbar-optional", title: t("session.title", { actor: app.session.actor, role: tk("role", role), auth: app.session.auth }) }, icon("user"), app.session.actor.replace(/^human:/, ""), " · ", tk("role", role)),
    app.session.auth !== "none" ? h("button", { class: "btn", type: "button", onclick: signOut, title: t("signin.out_title") }, t("signin.out")) : null);
  paintCrumbs(route);
  paintLive();
}

function paintRail(route) {
  const rail = $("rail");
  if (!route.op) return clear(rail);
  const active = route.screen === "mission" ? "missions" : route.screen;
  const items = SCREENS.map((screen) =>
    h("a", { class: "rail-item", href: router.href(["o", route.op.name, screen.id === "dashboard" ? null : screen.id]), "aria-current": screen.id === active ? "page" : null, title: `${tk("nav", screen.id)} (g ${screen.key})`, dataset: { screen: screen.id } },
      icon(screen.icon), h("span", { class: "label" }, tk("nav", screen.id)), h("kbd", {}, `g ${screen.key}`)));
  clear(rail, items,
    h("div", { class: "rail-foot" }, h("button", { class: "rail-item", type: "button", style: { width: "100%", border: "0", background: "none", cursor: "pointer" }, onclick: toggleRail, title: t("nav.collapse") }, icon("menu"), h("span", { class: "label" }, t("nav.collapse")))));
  // pending approvals are the one thing that must be visible from every screen
  api.get(`/api/operations/${route.op.id}/summary`).then((summary) => {
    const pending = (summary.actions && summary.actions.pending) || 0;
    const link = rail.querySelector('[data-screen="actions"]');
    if (!link || !pending || link.querySelector(".count")) return;
    link.querySelector("kbd").before(h("span", { class: "count alert", title: t("actions.pending_n", { n: pending }) }, String(pending)));
  }).catch(() => {});
  // fact proposals awaiting a decision: also visible from every screen, on the knowledge item
  api.get(`/api/environments/${encodeURIComponent(route.op.environment)}/facts?status=proposed`).then((proposals) => {
    const link = rail.querySelector('[data-screen="knowledge"]');
    if (!link || !proposals.length || link.querySelector(".count")) return;
    link.querySelector("kbd").before(h("span", { class: "count alert", title: t("knowledge.proposals_title", { n: proposals.length }) }, String(proposals.length)));
  }).catch(() => {});
  // alert groups waiting for triage (those the queue works on): visible from every screen
  api.get(`/api/operations/${route.op.id}/alerts?state=new&limit=1000`).then((groups) => {
    const waiting = newCount(groups);
    const link = rail.querySelector('[data-screen="alerts"]');
    if (!link || !waiting || link.querySelector(".count")) return;
    link.querySelector("kbd").before(h("span", { class: "count alert", title: t("alerts.rail_title", { n: waiting }) }, String(waiting)));
  }).catch(() => {});
}

function applyRail() {
  const narrow = window.matchMedia("(max-width: 1100px)").matches;
  $("app").classList.toggle("rail-min", app.railMin || narrow);
  tour.refresh();
}

function toggleRail() {
  app.railMin = !app.railMin;
  setPref("rail", app.railMin ? "min" : "full");
  applyRail();
}

// ---------------------------------------------------------------- palette, help, token

async function paletteItems() {
  const route = resolve();
  const items = [];
  if (route.op) {
    for (const screen of SCREENS) {
      items.push({ group: t("palette.screen"), label: tk("nav", screen.id), hint: `g ${screen.key}`, run: () => router.go(["o", route.op.name, screen.id === "dashboard" ? null : screen.id]) });
    }
    try {
      const missions = await api.get(`/api/operations/${route.op.id}/missions`);
      for (const m of missions.slice(0, 200)) {
        items.push({ group: t("palette.mission"), label: m.title, hint: tk("mission", ui.missionState(m)), run: () => router.go(["o", route.op.name, "m", m.id]) });
      }
    } catch {
      /* the palette still works without missions */
    }
  }
  for (const op of app.ops) items.push({ group: t("palette.operation"), label: op.name, hint: op.archived_at ? t("ops.archived") : tk("phase", op.phase), run: () => router.go(["o", op.name]) });
  items.push({ group: t("palette.command"), label: t("nav.operations"), hint: "g o", run: () => router.go([]) });
  items.push({ group: t("palette.command"), label: t("nav.sources"), hint: "g s", run: () => router.go(["sources"]) });
  items.push({ group: t("palette.command"), label: t("prefs.theme"), hint: "t", run: toggleTheme });
  items.push({ group: t("palette.command"), label: t("prefs.lang", { lang: lang() === "pl" ? "English" : "polski" }), hint: "L", run: toggleLang });
  items.push({ group: t("palette.command"), label: t("help.cmd_screen"), hint: "?", run: () => openHelp() });
  items.push({ group: t("palette.command"), label: t("help.title"), run: () => openHelp({ shortcuts: true }) });
  items.push({ group: t("palette.command"), label: t("tour.start"), run: () => tour.start() });
  if (app.session.auth !== "none") items.push({ group: t("palette.command"), label: t("signin.out"), run: signOut });
  return items;
}

async function openPalette() {
  if (ui.dialogOpen()) return;
  const all = await paletteItems();
  let shown = all;
  let index = 0;
  const list = h("ul", { role: "listbox", id: "palette-list", "aria-label": t("palette.title") });
  const input = h("input", { type: "text", placeholder: t("palette.placeholder"), "aria-label": t("palette.title"), role: "combobox", "aria-expanded": "true", "aria-controls": "palette-list", autocomplete: "off", spellcheck: "false" });
  const run = (item) => { ui.closeDialog(); item.run(); };
  const paint = () => {
    clear(list, shown.slice(0, 60).map((item, i) =>
      h("li", { role: "option", id: `palette-${i}`, "aria-selected": String(i === index), onclick: () => run(item), onmousemove: () => { if (index !== i) { index = i; paint(); } } },
        h("span", { class: "group" }, item.group), h("span", { class: "grow trunc" }, item.label), item.hint ? h("span", { class: "faint" }, item.hint) : null)),
      shown.length ? null : h("li", { class: "faint" }, t("palette.empty")));
    input.setAttribute("aria-activedescendant", shown.length ? `palette-${index}` : "");
    const selected = list.querySelector('[aria-selected="true"]');
    if (selected) selected.scrollIntoView({ block: "nearest" });
  };
  input.addEventListener("input", () => {
    const words = input.value.toLowerCase().split(/\s+/).filter(Boolean);
    shown = all.filter((item) => words.every((w) => `${item.group} ${item.label}`.toLowerCase().includes(w)));
    index = 0;
    paint();
  });
  input.addEventListener("keydown", (event) => {
    if (event.key === "ArrowDown") { event.preventDefault(); index = Math.min(index + 1, Math.min(shown.length, 60) - 1); paint(); }
    else if (event.key === "ArrowUp") { event.preventDefault(); index = Math.max(index - 1, 0); paint(); }
    else if (event.key === "Enter" && shown[index]) { event.preventDefault(); run(shown[index]); }
  });
  paint();
  ui.dialog({ node: h("div", { class: "palette", role: "dialog", "aria-modal": "true", "aria-label": t("palette.title") }, input, list,
    h("div", { class: "hint" }, h("span", {}, h("kbd", {}, "↑"), " ", h("kbd", {}, "↓"), " ", t("palette.hint_move")), h("span", {}, h("kbd", {}, "Enter"), " ", t("palette.hint_open")), h("span", {}, h("kbd", {}, "Esc"), " ", t("palette.hint_close")))) });
}

/** Help panel of the screen that is on, with the shortcuts as a second section. */
function openHelp({ shortcuts = false } = {}) {
  if (ui.dialogOpen()) return;
  const rows = [
    ["Ctrl K", "help.palette"], ["g d m l a t c", "help.go1"], ["g e k i r q w", "help.go2"], ["g o", "help.go_ops"], ["g s", "help.go_sources"],
    ["j  k", "help.move"], ["Enter", "help.open"], ["→  ←", "help.drawer_focus"], ["Esc", "help.close"], ["/", "help.filter"],
    ["[  ]", "help.tabs"], ["1 … 6", "help.tab_n"], ["t", "help.theme"], ["L", "help.lang"], ["?", "help.this"],
  ];
  help.open({ screen: resolve().screen, rows, shortcuts, onTour: () => tour.start() });
}

// One sign-in dialog at a time, however many requests got a 401 meanwhile.
let signInPending = null;

/** Resolves to a bearer token (from a sign-in or a pasted API token), or null when dismissed. */
function askToken() {
  if (!signInPending) signInPending = openSignIn().then(adoptSession).finally(() => { signInPending = null; });
  return signInPending;
}

/** Signing in again mid-work may mean a different user or role: reload who we are and repaint. */
async function adoptSession(value) {
  if (!value || !app.session) return value;
  api.setToken(value.trim());
  try {
    app.session = await api.get("/api/session", 0);
    ui.setClassificationMarks(app.session.classification_marks);
    setTimeout(render, 0);
  } catch {
    /* the retried request reports the problem */
  }
  return value;
}

function openSignIn() {
  return new Promise((resolve) => {
    let done = false;
    let mode = "account";
    let busy = false;
    const finish = (value) => { if (done) return; done = true; ui.closeDialog(); resolve(value); };

    const message = h("p", { class: "errorbox", role: "alert", hidden: true });
    const showError = (text) => { message.textContent = text || ""; message.hidden = !text; };
    const user = h("input", { class: "input", type: "text", name: "username", autocomplete: "username", autocapitalize: "none", spellcheck: "false", autofocus: true, style: { width: "100%" } });
    const pass = h("input", { class: "input", type: "password", name: "password", autocomplete: "current-password", style: { width: "100%" } });
    const apiToken = h("input", { class: "input", type: "password", name: "token", autocomplete: "off", style: { width: "100%" } });
    const accountPane = h("div", { class: "col" }, h("p", { class: "muted" }, t("signin.text")), ui.field(t("signin.user"), user), ui.field(t("signin.password"), pass));
    const tokenPane = h("div", { class: "col", hidden: true }, h("p", { class: "muted" }, t("token.text")), ui.field(t("token.label"), apiToken, t("token.help")));
    const submit = ui.button(t("signin.submit"), { kind: "primary", type: "submit" });

    const failure = (error) => {
      if (error.status === 429) return t("signin.locked");
      if (error.status === 503) return t("signin.directory_down");
      if (error.status === 0) return t("signin.unreachable");
      return error.detail || t("signin.failed");
    };
    const attempt = async () => {
      if (busy) return;
      showError("");
      if (mode === "token") {
        if (apiToken.value.trim()) finish(apiToken.value);
        return;
      }
      if (!user.value.trim() || !pass.value) return;
      busy = true;
      submit.disabled = true;
      try {
        const result = await api.login(user.value.trim(), pass.value);
        finish(result.token);
      } catch (error) {
        showError(failure(error));
        pass.focus();
      } finally {
        pass.value = "";
        busy = false;
        submit.disabled = false;
      }
    };
    const tabs = h("div", {});
    const paintTabs = () => {
      clear(tabs, ui.tabs([{ id: "account", label: t("signin.tab_account") }, { id: "token", label: t("signin.tab_token") }], mode, (id) => {
        mode = id;
        accountPane.hidden = id !== "account";
        tokenPane.hidden = id !== "token";
        showError("");
        paintTabs();
        (id === "account" ? user : apiToken).focus();
      }, t("signin.title")));
    };
    paintTabs();
    const form = h("form", { class: "col", novalidate: true, onsubmit: (event) => { event.preventDefault(); attempt(); } }, tabs, message, accountPane, tokenPane,
      h("div", { class: "row" }, ui.button(t("action.cancel"), { onclick: () => finish(null) }), submit));
    ui.dialog({ title: t("signin.title"), body: form, keep: true, onClose: () => finish(null) });
  });
}

async function signOut() {
  await api.logout();
  location.reload(); // back through boot: the 401 on /api/session opens the sign-in dialog, the URL stays
}

// ---------------------------------------------------------------- keyboard

function navItems() {
  return [...document.querySelectorAll("#main [data-nav-item]")].filter((node) => node.offsetParent !== null);
}

function moveSelection(delta) {
  const items = navItems();
  if (!items.length) return;
  const active = document.activeElement && document.activeElement.closest ? document.activeElement.closest("[data-nav-item]") : null;
  let index = items.indexOf(active);
  if (index < 0) index = items.findIndex((node) => node.getAttribute("aria-selected") === "true");
  const next = items[Math.max(0, Math.min(items.length - 1, index < 0 ? (delta > 0 ? 0 : items.length - 1) : index + delta))];
  if (!next) return;
  next.focus({ preventScroll: true });
  next.scrollIntoView({ block: "nearest" });
  // with the drawer open, moving changes what it shows
  if ($("drawer").firstChild && next.tagName !== "A") next.click();
}

function cycleTab(delta) {
  const tabsNow = [...document.querySelectorAll('#main [role="tab"]')];
  if (!tabsNow.length) return;
  const index = tabsNow.findIndex((node) => node.getAttribute("aria-selected") === "true");
  const next = tabsNow[(index + delta + tabsNow.length) % tabsNow.length];
  next.click();
}

let pendingG = 0;

function onKey(event) {
  const target = event.target;
  const typing = target.isContentEditable || ["INPUT", "TEXTAREA", "SELECT"].includes(target.tagName);
  if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
    event.preventDefault();
    openPalette();
    return;
  }
  if (event.key === "Escape") {
    // Esc closes the dialog from wherever focus is (the dialog also handles it when focus is inside)
    if (ui.dialogOpen()) { event.preventDefault(); ui.dismissDialog(); return; }
    if (tour.active() && !typing) { event.preventDefault(); tour.skip(); return; }
    if (typing) { target.blur(); return; }
    const close = document.querySelector("#drawer [data-drawer-close]");
    if (close) { event.preventDefault(); close.click(); }
    return;
  }
  if (typing || ui.dialogOpen() || event.ctrlKey || event.metaKey || event.altKey) return;

  if (pendingG && Date.now() - pendingG < 1500) {
    pendingG = 0;
    const key = event.key.toLowerCase();
    if (key === "o") { event.preventDefault(); router.go([]); return; }
    if (key === "s") { event.preventDefault(); router.go(["sources"]); return; }
    const screen = SCREENS.find((s) => s.key === key);
    const route = resolve();
    if (screen && route.op) { event.preventDefault(); router.go(["o", route.op.name, screen.id === "dashboard" ? null : screen.id]); }
    return;
  }
  switch (event.key) {
    case "g": pendingG = Date.now(); break;
    case "j": case "ArrowDown":
      if (event.key === "ArrowDown" && !(target.closest && target.closest("[data-nav-item]"))) break;
      event.preventDefault(); moveSelection(1); break;
    case "k": case "ArrowUp":
      if (event.key === "ArrowUp" && !(target.closest && target.closest("[data-nav-item]"))) break;
      event.preventDefault(); moveSelection(-1); break;
    case "Enter": {
      const item = target.closest ? target.closest("[data-nav-item]") : null;
      if (item && item === target && item.tagName !== "A" && item.tagName !== "BUTTON") { event.preventDefault(); item.click(); }
      break;
    }
    case "ArrowRight": {
      const title = $("drawer-title");
      if (title && target.closest && target.closest("[data-nav-item]")) { event.preventDefault(); title.focus(); }
      break;
    }
    case "ArrowLeft": {
      if (target.closest && target.closest("#drawer")) {
        const selected = document.querySelector('#main [data-nav-item][aria-selected="true"]');
        if (selected) { event.preventDefault(); selected.focus(); }
      }
      break;
    }
    case "/": {
      const filter = document.querySelector("#main [data-filter]");
      if (filter) { event.preventDefault(); filter.focus(); filter.select?.(); }
      break;
    }
    case "[": cycleTab(-1); break;
    case "]": cycleTab(1); break;
    case "t": toggleTheme(); break;
    case "L": toggleLang(); break;
    case "?": openHelp(); break;
    default:
      if (/^[1-9]$/.test(event.key)) {
        const tab = document.querySelectorAll('#main [role="tab"]')[Number(event.key) - 1];
        if (tab) tab.click();
      }
  }
}

// ---------------------------------------------------------------- boot

function paintNet({ offline }) {
  const bar = $("netbar");
  bar.hidden = !offline;
  if (offline) clear(bar, icon("warning"), t("state.offline"), h("span", { class: "muted" }, t("state.offline_retry")));
  $("main").classList.toggle("stale", offline);
  if (!offline && app.session) { api.invalidate(); render(); }
}

function showToast({ text, tone }) {
  const node = h("div", { class: ["toast", tone] }, text);
  $("toasts").append(node);
  setTimeout(() => node.remove(), tone === "error" ? 6000 : 3000);
}

async function boot() {
  // ?theme=light|dark and ?lang=pl|en in the address override stored preferences (shared links)
  const override = new URLSearchParams(location.search);
  const theme = override.get("theme");
  applyTheme(theme === "light" || theme === "dark" ? theme : pref("theme", window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark"));
  setTimeZone(pref("tz", "utc"));
  app.railMin = pref("rail", "full") === "min";
  applyRail();
  window.matchMedia("(max-width: 1100px)").addEventListener("change", applyRail);
  api.onTokenNeeded(askToken);
  on("net", paintNet);
  on("toast", showToast);
  on("help", (detail) => openHelp(detail || {}));
  on("refresh", (prefix) => { api.invalidate(prefix || "/api/"); render(); });
  const forcedLang = ["pl", "en"].includes(override.get("lang")) ? override.get("lang") : null;
  await setLang(forcedLang || pref("lang", "pl"));
  try {
    app.session = await api.get("/api/session", 0);
    if (!forcedLang && !pref("lang", null)) await setLang(app.session.language);
    ui.setClassificationLevels(app.session.classification.levels);
    ui.setClassificationMarks(app.session.classification_marks);
    app.ops = await api.get(OPS_URL, 0);
  } catch (error) {
    clear($("main"), ui.errorBox(error, () => location.reload()));
    api.watchConnection();
    on("net", ({ offline }) => { if (!offline) location.reload(); });
    return;
  }
  // a route change closes any open dialog (a stale one must not float over another screen)
  window.addEventListener("hashchange", () => { ui.dismissDialog({ route: true }); render(); });
  document.addEventListener("keydown", onKey);
  api.watchConnection();
  render();
}

boot();
