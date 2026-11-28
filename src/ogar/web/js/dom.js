// DOM helpers. Everything that reaches the page goes through h()/s(): text is always a text
// node, never markup (ADR-014).

const SVG_NS = "http://www.w3.org/2000/svg";

function apply(node, attrs) {
  for (const [key, value] of Object.entries(attrs || {})) {
    if (value === null || value === undefined || value === false) continue;
    if (key === "class") node.setAttribute("class", Array.isArray(value) ? value.filter(Boolean).join(" ") : value);
    else if (key === "dataset") for (const [k, v] of Object.entries(value)) { if (v !== null && v !== undefined) node.dataset[k] = v; }
    else if (key === "style" && typeof value === "object") for (const [k, v] of Object.entries(value)) node.style.setProperty(k, v);
    else if (key.startsWith("on") && typeof value === "function") node.addEventListener(key.slice(2).toLowerCase(), value);
    else if (value === true) node.setAttribute(key, "");
    else node.setAttribute(key, String(value));
  }
}

function append(node, children) {
  for (const child of children.flat(Infinity)) {
    if (child === null || child === undefined || child === false || child === "") continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

/** Create an HTML element: h("div", {class: "x", onclick: fn}, child, "text", [more]). */
export function h(tag, attrs, ...children) {
  const node = document.createElement(tag);
  apply(node, attrs);
  return append(node, children);
}

/** Create an SVG element. */
export function s(tag, attrs, ...children) {
  const node = document.createElementNS(SVG_NS, tag);
  apply(node, attrs);
  return append(node, children);
}

export function clear(node, ...children) {
  node.replaceChildren();
  return append(node, children);
}

export const $ = (id) => document.getElementById(id);

// 16x16 stroke icons, hand-drawn for this UI (no icon font, no external set).
const ICONS = {
  dashboard: "M2.5 2.5h4.5v6h-4.5zM9 2.5h4.5v3.5H9zM9 8h4.5v5.5H9zM2.5 10.5h4.5v3h-4.5z",
  missions: "M8 1.8v2.4M8 11.8v2.4M1.8 8h2.4M11.8 8h2.4M8 4.6a3.4 3.4 0 1 0 0 6.8 3.4 3.4 0 0 0 0-6.8zM8 7.6v.8",
  alerts: "M4 11V7.500a4 4 0 0 1 8 0V11l1.500 1.500h-11zM6.500 14h3",
  ledger: "M3 2.5h10v11H3zM5.5 5.5h5M5.5 8h5M5.5 10.5h3",
  actions: "M8 1.8l5 2v3.6c0 3-2 5.4-5 6.8-3-1.4-5-3.8-5-6.8V3.800zM5.8 8l1.6 1.6 2.9-3.2",
  detections: "M2 8h2.2l1.6-4 2.6 8 1.8-5.2 1 1.2H14",
  coverage: "M2.5 2.5h3v3h-3zM6.5 2.5h3v3h-3zM10.500 2.5h3v3h-3zM2.5 6.5h3v3h-3zM6.5 6.5h3v3h-3zM2.5 10.5h3v3h-3zM10.500 6.5h3v3h-3zM6.5 10.5h3v3h-3z",
  environment: "M8 13.5v-4M4.6 6.2a4.800 4.800 0 0 1 6.8 0M2.6 4.2a7.600 7.600 0 0 1 10.8 0M8 9.5a.9.9 0 1 0 0-1.800.9.9 0 0 0 0 1.800zM5.5 13.5h5",
  knowledge: "M3 3.2c1.800-.6 3.500-.4 5 .6 1.500-1 3.200-1.200 5-.6v9.200c-1.800-.6-3.500-.4-5 .6-1.500-1-3.200-1.200-5-.6zM8 3.800v9.200",
  intel: "M8 2a6 6 0 1 0 0 12A6 6 0 0 0 8 2zM2 8h12M8 2c1.800 1.700 2.600 3.700 2.600 6S9.800 12.300 8 14M8 2C6.200 3.700 5.400 5.700 5.400 8s.8 4.300 2.600 6",
  reports: "M4 1.800h5.500L12.500 4.800v9.400H4zM9.500 1.800v3h3M6 8h4.500M6 10.500h4.500",
  quality: "M2.5 13.500V9.500M6.200 13.500V6M9.800 13.500V8M13.500 13.500V3",
  operations: "M2 4.500l6-2.500 6 2.500-6 2.500zM2 8l6 2.500L14 8M2 11.500L8 14l6-2.500",
  search: "M7 2.500a4.500 4.500 0 1 0 0 9 4.500 4.500 0 0 0 0-9zM10.300 10.300l3.200 3.200",
  close: "M3.500 3.500l9 9M12.500 3.500l-9 9",
  check: "M3 8.500l3.200 3.200L13 4.800",
  checks: "M1.500 8.500l3 3 5.500-6M7.500 10.800l.8.800 6-6.800",
  blocked: "M8 2a6 6 0 1 0 0 12A6 6 0 0 0 8 2zM3.800 3.800l8.400 8.400",
  cross: "M8 2a6 6 0 1 0 0 12A6 6 0 0 0 8 2zM5.800 5.800l4.400 4.400M10.200 5.800l-4.400 4.400",
  clock: "M8 2a6 6 0 1 0 0 12A6 6 0 0 0 8 2zM8 4.800V8l2.200 1.400",
  eyeoff: "M2 8s2.200-4 6-4 6 4 6 4-2.200 4-6 4-6-4-6-4zM8 6.200a1.800 1.800 0 1 0 0 3.600 1.800 1.800 0 0 0 0-3.600zM2.500 13.500l11-11",
  eye: "M2 8s2.200-4 6-4 6 4 6 4-2.200 4-6 4-6-4-6-4zM8 6.200a1.800 1.800 0 1 0 0 3.600 1.800 1.800 0 0 0 0-3.600z",
  diamond: "M8 2l6 6-6 6-6-6z",
  circle: "M8 2.500a5.500 5.500 0 1 0 0 11 5.500 5.500 0 0 0 0-11z",
  half: "M8 2.500a5.500 5.500 0 1 0 0 11 5.500 5.500 0 0 0 0-11zM8 2.500v11M8 5l3 0M8 8h5M8 11h3",
  dots: "M8 2.500a5.500 5.500 0 1 0 0 11 5.500 5.500 0 0 0 0-11zM5.500 8h.01M8 8h.01M10.500 8h.01",
  external: "M9 2.500h4.500V7M13.500 2.500L7.500 8.500M11.500 9.500v4h-9v-9h4",
  copy: "M5.500 5.500h8v8h-8zM2.500 10.500v-8h8",
  download: "M8 2v8.500M4.500 7.500L8 11l3.500-3.500M2.500 13.500h11",
  refresh: "M13 8a5 5 0 1 1-1.500-3.600M13 2.500v3h-3",
  sun: "M8 5.200a2.800 2.800 0 1 0 0 5.600 2.800 2.800 0 0 0 0-5.600zM8 1.500v1.500M8 13v1.500M1.500 8H3M13 8h1.500M3.400 3.400l1.100 1.100M11.500 11.500l1.100 1.100M3.400 12.600l1.100-1.100M11.500 4.500l1.100-1.100",
  moon: "M13 9.500A5.500 5.500 0 0 1 6.500 3 5.500 5.500 0 1 0 13 9.500z",
  help: "M8 2a6 6 0 1 0 0 12A6 6 0 0 0 8 2zM6.300 6.300a1.800 1.800 0 1 1 2.600 1.600c-.6.3-.9.700-.9 1.300M8 11.300v.01",
  user: "M8 8a2.800 2.800 0 1 0 0-5.600A2.800 2.800 0 0 0 8 8zM2.800 13.800c.6-2.400 2.600-3.800 5.200-3.800s4.600 1.400 5.200 3.800",
  chevron: "M6 3.500L10.500 8 6 12.500",
  chevdown: "M3.500 6L8 10.500 12.500 6",
  plus: "M8 3v10M3 8h10",
  warning: "M8 2.200l6.300 11H1.700zM8 6.500v3.200M8 11.600v.01",
  info: "M8 2a6 6 0 1 0 0 12A6 6 0 0 0 8 2zM8 7.300v3.700M8 5v.01",
  sensor: "M8 9.800a1.300 1.300 0 1 0 0-2.600 1.300 1.300 0 0 0 0 2.600zM5.200 11.300a4 4 0 0 1 0-5.600M10.800 5.700a4 4 0 0 1 0 5.600M3.200 13.300a6.800 6.800 0 0 1 0-9.600M12.800 3.700a6.800 6.800 0 0 1 0 9.600",
  host: "M2 3h12v7.500H2zM5.500 13.500h5M8 10.500v3",
  database: "M3 4c0-1.100 2.200-2 5-2s5 .9 5 2-2.200 2-5 2-5-.9-5-2zM3 4v8c0 1.100 2.200 2 5 2s5-.9 5-2V4M3 8c0 1.100 2.200 2 5 2s5-.9 5-2",
  field: "M2.500 4.500h11M2.500 8h11M2.500 11.500h6",
  cluster: "M8 1.800l2.600 1.500v3L8 7.800 5.400 6.300v-3zM4 8.600l2.600 1.500v3L4 14.600 1.400 13.100v-3zM12 8.600l2.600 1.500v3L12 14.600l-2.600-1.500v-3z",
  graph: "M3.500 5.500a1.700 1.700 0 1 0 0-3.400 1.700 1.700 0 0 0 0 3.400zM3.500 13.900a1.700 1.700 0 1 0 0-3.400 1.700 1.700 0 0 0 0 3.400zM12.500 9.700a1.700 1.700 0 1 0 0-3.400 1.700 1.700 0 0 0 0 3.400zM5.100 4.500l5.900 2.800M5.100 11.500l5.900-2.800",
  tree: "M3 2.500v8.500h3.500M3 5.500h3.500M6.500 4h7v3h-7zM6.500 9.500h7v3h-7z",
  trace: "M2.500 3.500h3M2.500 8h3M2.500 12.500h3M8 3.500h5.500M8 8h5.500M8 12.500h5.500",
  chat: "M2.500 3h11v8h-6.500l-3 2.500V11h-1.500z",
  lead: "M3 14V2.500M3 3h8.500l-2 2.800 2 2.800H3",
  note: "M3 2.500h10v8l-3 3H3zM10 13.500v-3h3",
  intent: "M2.500 8h9M8.500 4.500L12 8l-3.500 3.500M13.500 3v10",
  finding: "M8 1.800l1.900 3.900 4.300.6-3.100 3 .7 4.300L8 11.500l-3.800 2.100.7-4.300-3.100-3 4.300-.6z",
  lock: "M4 7.500h8v6H4zM5.500 7.500V5.300a2.500 2.500 0 0 1 5 0v2.200",
  filter: "M2 3h12l-4.500 5.500v4.500l-3-1.500v-3z",
  play: "M4.500 2.800v10.400L13 8z",
  lang: "M2 4h7M5.500 2.500V4M3.500 4c.4 2.200 1.800 3.900 4 5M7.500 4c-.4 2.200-1.800 3.900-4.500 5M8.500 13.500l2.500-6 2.500 6M9.300 11.800h3.400",
  menu: "M2.500 4h11M2.500 8h11M2.500 12h11",
  arrowright: "M2.500 8h11M9.500 4l4 4-4 4",
  zoomin: "M7 2.500a4.500 4.500 0 1 0 0 9 4.500 4.500 0 0 0 0-9zM10.300 10.300l3.200 3.200M5 7h4M7 5v4",
  zoomout: "M7 2.500a4.500 4.500 0 1 0 0 9 4.500 4.500 0 0 0 0-9zM10.300 10.300l3.200 3.200M5 7h4",
  fit: "M2.500 6V2.500H6M10 2.500h3.500V6M13.500 10v3.500H10M6 13.500H2.500V10",
  retention: "M8 2a6 6 0 1 1-5.600 3.800M2 2.500v3.300h3.300M8 5v3l2 1.500",
  archive: "M2 3.500h12v3H2zM3 6.500v7h10v-7M6.500 9h3",
  trash: "M3 4.500h10M6.500 4.500V2.800h3v1.700M4.500 4.500l.6 9h5.800l.6-9M7 7v4M9 7v4",
  table: "M2 3h12v10H2zM2 6.500h12M2 10h12M6 6.500V13",
};

/** Inline SVG icon. Decorative unless ``label`` is given. */
export function icon(name, label) {
  const node = s("svg", { class: "icon", viewBox: "0 0 16 16", "aria-hidden": label ? null : "true", role: label ? "img" : null, "aria-label": label || null });
  node.append(s("path", { d: ICONS[name] || ICONS.info }));
  return node;
}

export function hasIcon(name) {
  return name in ICONS;
}
