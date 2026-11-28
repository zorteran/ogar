// Guided tour: a short, optional walk over the shell, shown once per browser and restartable from
// the help panel and the command palette. A small non-modal callout sits next to the element it
// explains: no dimming layer, nothing blocks a click, the page stays usable throughout. When the
// element is not on screen (no operation open, rail hidden) the callout is centred instead.

import { $, clear, h } from "./dom.js";
import { t, tk } from "./i18n.js";
import * as prefs from "./prefs.js";
import * as ui from "./ui.js";

const SEEN = "tour-seen";
const GAP = 12; // between the callout and its anchor, and to the viewport edge

/** id = i18n key under tour.<id>.*; anchor = CSS selector; side = where the callout prefers to sit. */
export const STEPS = [
  { id: "opswitch", anchor: '[data-tour="opswitch"]', side: "below" },
  { id: "dashboard", anchor: '#rail [data-screen="dashboard"]', side: "right" },
  { id: "environment", anchor: '#rail [data-screen="environment"]', side: "right" },
  { id: "alerts", anchor: '#rail [data-screen="alerts"]', side: "right" },
  { id: "missions", anchor: '#rail [data-screen="missions"]', side: "right" },
  { id: "detections", anchor: '#rail [data-screen="detections"]', side: "right" },
  { id: "actions", anchor: '#rail [data-screen="actions"]', side: "right" },
  { id: "help", anchor: '[data-tour="help"]', side: "below" },
];

const state = { active: false, index: 0, host: null, shown: null, returnFocus: null, observer: null };

export const active = () => state.active;
export const seen = () => prefs.read(SEEN) === "1";

// ---------------------------------------------------------------- placement

/** An anchor counts only when it is really on screen (hidden by a media query = width 0). */
function anchorOf(step) {
  const node = document.querySelector(step.anchor);
  if (!node) return null;
  const rect = node.getBoundingClientRect();
  const visible = rect.width > 0 && rect.height > 0 && rect.bottom > 0 && rect.right > 0 && rect.left < window.innerWidth && rect.top < window.innerHeight;
  return visible ? { node, rect } : null;
}

const overlaps = (a, b) => a.left < b.right && a.right > b.left && a.top < b.bottom && a.bottom > b.top;

/** Position the callout next to the anchor without covering it; centred when nothing fits. */
function place(box, found, side) {
  const vw = window.innerWidth;
  const vh = window.innerHeight;
  const w = box.offsetWidth;
  const hgt = box.offsetHeight;
  // stay clear of the top bar: its controls (jobs, search, help) must stay reachable
  const bar = $("topbar");
  const minTop = Math.max(GAP, bar ? bar.getBoundingClientRect().bottom + 8 : GAP);
  const clamp = (value, max, min = GAP) => Math.max(min, Math.min(value, max - GAP));
  let spot = { left: (vw - w) / 2, top: Math.max(minTop, (vh - hgt) / 2) };
  box.classList.toggle("centred", true);
  if (found) {
    const r = found.rect;
    const options = {
      right: { left: r.right + GAP, top: r.top + r.height / 2 - hgt / 2 },
      below: { left: r.left + r.width / 2 - w / 2, top: r.bottom + GAP },
      left: { left: r.left - GAP - w, top: r.top + r.height / 2 - hgt / 2 },
      above: { left: r.left + r.width / 2 - w / 2, top: r.top - GAP - hgt },
    };
    const order = [side, ...["right", "below", "left", "above"].filter((s) => s !== side)];
    for (const name of order) {
      const o = options[name];
      const left = clamp(o.left, vw - w + GAP);
      const top = clamp(o.top, vh - hgt + GAP, minTop);
      const fits = left >= GAP - 1 && top >= minTop - 1 && left + w <= vw - GAP + 1 && top + hgt <= vh - GAP + 1;
      const rect = { left, top, right: left + w, bottom: top + hgt };
      if (fits && !overlaps(rect, r)) { spot = { left, top }; box.classList.toggle("centred", false); break; }
    }
  }
  box.style.setProperty("left", `${Math.round(spot.left)}px`);
  box.style.setProperty("top", `${Math.round(spot.top)}px`);
}

function mark(node) {
  if (state.shown && state.shown !== node) state.shown.classList.remove("tour-target");
  if (node) node.classList.add("tour-target");
  state.shown = node;
}

/** Re-find the anchor and place the callout again. The shell redraws the bar and the rail on
 *  every navigation, so the anchor may be a new node. */
export function refresh() {
  if (!state.active || !state.host || state.host.hidden) return;
  const found = anchorOf(STEPS[state.index]);
  mark(found ? found.node : null);
  place(state.host, found, STEPS[state.index].side);
}

// ---------------------------------------------------------------- the callout

function finish(markSeen = true) {
  if (!state.active) return;
  state.active = false;
  if (markSeen) prefs.write(SEEN, "1");
  mark(null);
  window.removeEventListener("resize", refresh);
  if (state.observer) state.observer.disconnect();
  state.observer = null;
  if (state.host) state.host.remove();
  state.host = null;
  const back = state.returnFocus;
  state.returnFocus = null;
  if (back && document.contains(back) && back !== document.body) back.focus({ preventScroll: true });
  else $("main").focus({ preventScroll: true });
}

export function skip() {
  finish(true);
}

function go(delta) {
  const next = state.index + delta;
  if (next < 0) return;
  if (next >= STEPS.length) return finish(true);
  state.index = next;
  paint(true);
}

function paint(focus) {
  const step = STEPS[state.index];
  const last = state.index === STEPS.length - 1;
  const next = ui.button(last ? t("tour.done") : t("tour.next"), { kind: "primary", onclick: () => go(1), dataset: { tour: "next" } });
  const box = state.host;
  clear(box,
    h("div", { class: "tour-head" },
      h("span", { class: "faint", id: "tour-count" }, t("tour.step", { n: state.index + 1, total: STEPS.length })),
      ui.iconButton("close", t("tour.skip"), { onclick: skip })),
    h("h2", { id: "tour-title" }, tk("tour", `${step.id}.title`)),
    h("p", { id: "tour-text" }, tk("tour", `${step.id}.text`)),
    h("div", { class: "tour-foot" },
      ui.button(t("tour.skip"), { class: "ghost", onclick: skip }),
      h("span", { class: "grow" }),
      state.index > 0 ? ui.button(t("tour.back"), { onclick: () => go(-1) }) : null,
      next),
    h("div", { class: "faint tour-keys" }, t("tour.keys")));
  refresh();
  if (focus) next.focus({ preventScroll: true });
}

/** Begin the tour from step one (the help panel, the palette, the first visit). */
export function start() {
  if (state.active) return;
  state.active = true;
  state.index = 0;
  state.returnFocus = document.activeElement;
  const host = h("div", {
    class: "tour", role: "dialog", "aria-modal": "false", "aria-label": t("tour.label"), "aria-labelledby": "tour-title", "aria-describedby": "tour-text",
    onkeydown: (event) => {
      if (event.key === "Escape") { event.preventDefault(); event.stopPropagation(); skip(); }
      else if (event.key === "ArrowRight") { event.preventDefault(); go(1); }
      else if (event.key === "ArrowLeft") { event.preventDefault(); go(-1); }
    },
  });
  state.host = host;
  document.body.append(host);
  window.addEventListener("resize", refresh);
  // a dialog (the help panel, a form) is above the callout: step aside while one is open
  const overlays = $("overlays");
  state.observer = new MutationObserver(() => { host.hidden = Boolean(overlays.firstChild); refresh(); });
  state.observer.observe(overlays, { childList: true });
  host.hidden = Boolean(overlays.firstChild);
  paint(true);
}

/** First visit: start once an operation is open (its rail is what the tour points at). */
export function maybeStart(route) {
  if (state.active || seen() || !route.op || route.screen === "unknown" || ui.dialogOpen()) return;
  start();
}
