// Reports: mission reports (stored when a mission closes) and operation reports (SITREP, final
// report, AAR). Operation reports are composed on demand, call the reporter model and leave an
// audit row, so they are only ever fetched by an explicit button press.

import * as api from "../api.js";
import { emit } from "../bus.js";
import { h, icon } from "../dom.js";
import { markdown } from "../md.js";
import { t, tk, tn } from "../i18n.js";
import { short } from "../parts.js";
import * as ui from "../ui.js";

const KINDS = ["sitrep", "final", "aar"];

/** Operation reports already built in this page: "<operation id>:<kind>" -> {state, text, error}.
 *  Survives re-renders so the text is not fetched (and the model not called) again. */
const built = new Map();

const finished = (mission) => mission.status === "closed" || mission.status === "failed";
const stamp = (mission) => mission.closed_at || mission.created_at;
const slug = (text) => String(text).toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 40) || "report";

// ---------------------------------------------------------------- operation reports

async function generate(op, kind, regenerate) {
  const key = `${op.id}:${kind}`;
  const path = `/api/operations/${op.id}/reports/${kind}`;
  if (built.get(key)?.state === "loading") return;
  if (regenerate) api.invalidate(path);
  built.set(key, { state: "loading" });
  // Redraw through the bus: the view that started the request may have been drawn again since.
  emit("refresh", path);
  try {
    built.set(key, { state: "done", text: await api.get(path, 600) });
  } catch (error) {
    built.set(key, { state: "error", error });
  }
  emit("refresh", path);
}

function operationPane(ctx, kind) {
  const op = ctx.op;
  const entry = built.get(`${op.id}:${kind}`);
  const title = tk("reports.kind", kind);
  const run = (regenerate) => generate(op, kind, regenerate);
  const generateButton = (label, regenerate, glyph) => ui.gated(ctx, "analyst", ui.button(label, { kind: regenerate ? undefined : "primary", glyph, onclick: () => run(regenerate), dataset: { fkey: "generate" } }), { ignoreArchive: true }); // reports are reads: they keep working on an archived operation

  const buttons = entry && entry.state === "done"
    ? [
      ui.button(t("report.download_md"), { glyph: "download", onclick: () => ui.saveText(`${slug(op.name)}-${kind}.md`, entry.text, "text/markdown") }),
      ui.button(t("action.print"), { glyph: "reports", onclick: () => window.print() }),
      generateButton(t("reports.regenerate"), true, "refresh"),
    ]
    : null;

  let body;
  if (!entry) {
    body = ui.panel(null, ui.empty(t("reports.on_demand"), t("reports.on_demand_detail"), { icon: "reports", action: generateButton(t("reports.generate"), false, "play") }));
  } else if (entry.state === "loading") {
    body = ui.panel(null, [h("div", { class: "muted", style: { "margin-bottom": "8px" }, role: "status" }, t("reports.building")), ui.skeleton(10)]);
  } else if (entry.state === "error") {
    body = ui.panel(null, [ui.errorBox(entry.error, () => run(true))]);
  } else {
    body = h("article", { class: "panel report" }, markdown(entry.text));
  }

  return [
    paneHead(title, op.classification, buttons),
    entry && entry.state === "done" ? h("div", { class: "faint rep-built" }, t("reports.built_note")) : null,
    body,
  ];
}

// ---------------------------------------------------------------- mission reports

function missionPane(ctx, mission) {
  const path = `/api/missions/${mission.id}/report`;
  const docxPath = `/api/missions/${mission.id}/report.docx`;
  const base = `${slug(ctx.op.name)}-${short(mission.id)}`;
  const ready = finished(mission);

  const downloadMd = async () => {
    try {
      ui.saveText(`${base}-report.md`, await api.get(path, 60), "text/markdown");
    } catch (error) {
      ctx.toast(error.detail || error.message, "error");
    }
  };
  const downloadDocx = async () => {
    try {
      ui.saveBlob(`${base}-report.docx`, await api.blob(docxPath));
    } catch (error) {
      ctx.toast(error.status === 404 ? t("reports.docx_missing") : error.detail || error.message, "error");
    }
  };

  const buttons = [
    ui.linkButton(t("reports.open_mission"), ctx.hrefMission(mission.id), { glyph: "missions" }),
    ready ? ui.button(t("report.download_md"), { glyph: "download", onclick: downloadMd }) : null,
    ready ? ui.button(t("report.download_docx"), { glyph: "download", onclick: downloadDocx }) : null,
    ready ? ui.button(t("action.print"), { glyph: "reports", onclick: () => window.print() }) : null,
  ];

  const body = ready
    ? ui.loader(
      () => api.get(path, 60),
      (text) => h("article", { class: "panel report" }, markdown(text)),
      { lines: 12, onError: (error) => (error.status === 404 ? ui.panel(null, ui.empty(t("reports.mission_missing"), t("reports.mission_missing_detail"), { compact: true, icon: "reports" })) : null) },
    )
    : ui.panel(null, ui.empty(t("report.not_ready"), t("report.not_ready_detail"), { icon: "clock", action: ui.linkButton(t("reports.open_mission"), ctx.hrefMission(mission.id), { glyph: "missions" }) }));

  return [
    paneHead(mission.title, mission.classification, buttons, [ui.missionBadge(mission), h("span", { class: "faint" }, ui.time(stamp(mission), "dt"))]),
    body,
  ];
}

function paneHead(title, classification, buttons, kicker) {
  return h("header", { class: "rep-head" },
    h("div", { class: "grow" },
      kicker ? h("div", { class: "row wrapping", style: { "margin-bottom": "4px" } }, kicker) : null,
      h("h2", { class: "rep-title" }, title)),
    h("div", { class: "row wrapping rep-actions" }, buttons),
    ui.classification(classification));
}

// ---------------------------------------------------------------- list

function listItem(ctx, { key, selected, onOpen, head, sub, extra }) {
  return h("li", {
    tabindex: "-1", "aria-selected": selected ? "true" : null, onclick: onOpen,
    dataset: { navItem: "1", fkey: key },
  }, h("div", { class: "grow rep-item" }, head, sub, extra));
}

function listPane(ctx, missions, selection) {
  const needle = (ctx.q.q || "").toLowerCase();
  const closed = missions.filter(finished).sort((a, b) => (stamp(a) < stamp(b) ? 1 : -1));
  const shown = needle ? closed.filter((m) => `${m.title} ${m.summary || ""} ${m.input_kind || ""}`.toLowerCase().includes(needle)) : closed;
  const open = missions.length - closed.length;

  return h("aside", { class: "rep-list", "aria-label": t("reports.list") },
    h("div", { class: "panel" },
      h("h3", { class: "title rep-group" }, t("reports.group_operation")),
      h("ul", { class: "list", "aria-label": t("reports.group_operation") }, KINDS.map((kind) => listItem(ctx, {
        key: `kind-${kind}`, selected: selection.kind === kind, onOpen: () => ctx.setQuery({ kind, m: null }),
        head: h("div", { class: "row" }, icon("reports"), h("strong", {}, tk("reports.kind", kind)), h("span", { class: "spacer" }), ui.tag(t("reports.on_demand_tag"), "grey", "clock")),
        sub: h("div", { class: "faint wrap" }, tk("reports.kind_desc", kind)),
      })))),
    h("div", { class: "panel" },
      h("h3", { class: "title rep-group" }, t("reports.group_missions"), " ", ui.count(closed.length)),
      h("div", { class: "toolbar rep-filter" }, ui.search(ctx.q.q, (value) => ctx.setQuery({ q: value }), t("reports.filter"))),
      shown.length
        ? h("ul", { class: "list", "aria-label": t("reports.group_missions") }, shown.map((m) => listItem(ctx, {
          key: `m-${m.id}`, selected: selection.mission && selection.mission.id === m.id, onOpen: () => ctx.setQuery({ m: m.id, kind: null }),
          head: h("div", { class: "clamp", style: { "--lines": "2" }, title: m.title }, m.title),
          sub: h("div", { class: "row wrapping faint" }, ui.missionBadge(m), ui.time(stamp(m))),
        })))
        : h("div", { class: "muted rep-empty" }, closed.length ? t("state.no_match") : t("reports.no_closed")),
      open ? h("div", { class: "faint rep-empty" }, tn("reports.open_missions", open)) : null),
    h("div", { class: "faint rep-handover" }, icon("download"), " ", t("reports.handover"), " ", h("code", { class: "chip mono" }, `ogar report handover -o ${ctx.op.name}`)));
}

// ---------------------------------------------------------------- view

export function view(ctx) {
  const base = `/api/operations/${ctx.op.id}`;
  const q = ctx.q;

  const body = ui.loader(() => api.get(`${base}/missions`), (missions) => {
    const kind = KINDS.includes(q.kind) ? q.kind : null;
    const picked = !kind && q.m ? missions.find((m) => m.id === q.m) : null;
    const newest = [...missions].filter(finished).sort((a, b) => (stamp(a) < stamp(b) ? 1 : -1))[0] || null;
    const mission = kind ? null : picked || (q.m ? null : newest);
    const selection = { kind, mission };

    let pane;
    if (kind) pane = operationPane(ctx, kind);
    else if (mission) pane = missionPane(ctx, mission);
    else if (q.m) pane = ui.empty(t("state.not_found"), t("reports.mission_unknown"), { icon: "warning" });
    else pane = ui.empty(t("reports.none"), t("reports.none_detail"), { icon: "reports" });

    return h("div", { class: "rep-layout" }, listPane(ctx, missions, selection), h("section", { class: "rep-pane", "aria-live": "polite" }, pane));
  }, { lines: 12 });

  return [
    ui.viewHead({ title: t("nav.reports"), sub: t("reports.sub"), classification: ctx.op.classification }),
    body,
  ];
}
