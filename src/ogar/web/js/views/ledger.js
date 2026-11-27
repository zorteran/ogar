// Query ledger of the operation: every query that reached (or was refused by) the guard.

import * as api from "../api.js";
import { h, icon } from "../dom.js";
import { t, tk } from "../i18n.js";
import { ledgerDrawer, ledgerTable } from "../parts.js";
import * as ui from "../ui.js";

const PAGE = 200;

export function view(ctx) {
  const q = ctx.q;
  const params = new URLSearchParams({ limit: String(PAGE) });
  for (const key of ["status", "source", "q", "before"]) if (q[key]) params.set(key, q[key]);
  if (q.mission) params.set("mission_id", q.mission);
  if (q.incomplete) params.set("incomplete", "true");
  const base = `/api/operations/${ctx.op.id}`;
  const close = () => ctx.setQuery({ row: null });

  const filters = ui.loader(
    () => Promise.all([api.get("/api/environments", 300), api.get(`${base}/missions`), api.get(`${base}/summary`)]),
    ([envs, missions, summary]) => {
      const env = envs.find((e) => e.name === ctx.op.environment);
      const sources = env ? env.sources.map((s) => s.name) : [];
      const rejected = Object.entries(summary.ledger).filter(([k]) => k.startsWith("rejected")).reduce((n, [, v]) => n + v, 0);
      const total = Object.values(summary.ledger).reduce((a, b) => a + b, 0);
      return h("div", { class: "toolbar" },
        ui.search(q.q, (value) => ctx.setQuery({ q: value, before: null }), t("ledger.filter")),
        ui.segmented([
          { value: "", label: t("filter.all"), count: total },
          { value: "ok", label: tk("qstatus", "ok"), count: summary.ledger.ok || 0 },
          { value: "rejected", label: t("ledger.rejected"), count: rejected },
          { value: "error", label: tk("qstatus", "error"), count: summary.ledger.error || 0 },
        ], q.status || "", (value) => ctx.setQuery({ status: value, before: null }), t("ledger.col.status")),
        sources.length > 1 ? ui.select([{ value: "", label: t("ledger.any_source") }, ...sources.map((s) => ({ value: s, label: s }))], q.source || "", (value) => ctx.setQuery({ source: value, before: null }), { "aria-label": t("ledger.col.source") }) : null,
        ui.select([{ value: "", label: t("ledger.any_mission") }, ...missions.map((m) => ({ value: m.id, label: m.title.slice(0, 60) }))], q.mission || "", (value) => ctx.setQuery({ mission: value, before: null }), { "aria-label": t("ledger.col.mission"), style: { "max-width": "260px" } }),
        h("button", { class: "btn", type: "button", "aria-pressed": String(Boolean(q.incomplete)), onclick: () => ctx.setQuery({ incomplete: q.incomplete ? null : 1, before: null }), title: t("ledger.incomplete_help") }, icon("eyeoff"), t("ledger.incomplete"), ui.count(summary.ledger_incomplete)));
    }, { lines: 1 });

  const body = ui.loader(
    () => Promise.all([api.get(`${base}/ledger?${params}`), api.get(`${base}/missions`)]),
    ([rows, missions]) => {
      const titles = Object.fromEntries(missions.map((m) => [m.id, m.title]));
      const selected = q.row ? rows.find((r) => r.id === q.row) : null;
      const prefix = /^[0-9a-f]{8}$/i.test(q.row || "");
      if (selected) ctx.drawer(ledgerDrawer(ctx, selected, titles, close));
      else if (prefix) {
        // alert groups name their sync query by the 8-character ref only: find the row among the newest
        const open = (row) => (row ? ctx.drawer(ledgerDrawer(ctx, row, titles, close)) : ctx.drawer(ui.drawer({ title: t("state.not_found"), onClose: close, body: ui.note(t("ledger.row_missing"), "amber", "warning") })));
        const known = rows.find((r) => r.id.startsWith(q.row.toLowerCase()));
        if (known) open(known);
        else api.get(`${base}/ledger?limit=1000`).then((all) => open(all.find((r) => r.id.startsWith(q.row.toLowerCase())))).catch(() => open(null));
      } else if (q.row) {
        api.get(`/api/ledger/${q.row}`).then((row) => ctx.drawer(ledgerDrawer(ctx, row, titles, close))).catch(() => ctx.drawer(ui.drawer({ title: t("state.not_found"), onClose: close, body: ui.note(t("ledger.row_missing"), "amber", "warning") })));
      }
      return [
        ledgerTable(rows, { ctx, missions: titles, selected: q.row, onOpen: (row) => ctx.setQuery({ row: row.id }) }),
        h("div", { class: "row", style: { "margin-top": "8px" } },
          h("span", { class: "faint" }, t("ledger.shown", { n: rows.length })),
          q.before ? ui.button(t("ledger.newest"), { class: "small", onclick: () => ctx.setQuery({ before: null }) }) : null,
          rows.length >= PAGE ? ui.button(t("ledger.older"), { class: "small", onclick: () => ctx.setQuery({ before: rows[rows.length - 1].created_at, row: null }, false) }) : null),
      ];
    }, { lines: 12 });

  return [ui.viewHead({ title: t("nav.ledger"), sub: t("ledger.sub"), classification: ctx.op.classification }), filters, body];
}
