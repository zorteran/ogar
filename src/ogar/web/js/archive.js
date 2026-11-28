// Putting an operation away: archive (reversible, read-only) and delete (only an empty one).
// The rules live on the server (services/operations.py); this file asks, explains a refusal in
// words and keeps the same menu on the list and on the dashboard. An archived operation is
// shown read-only everywhere: ``ui.gated`` disables its write controls, ``banner`` says why.

import * as api from "./api.js";
import { clear, h, icon } from "./dom.js";
import { fmt, t, tk } from "./i18n.js";
import * as router from "./router.js";
import * as ui from "./ui.js";

const needs = (role) => t("rbac.needs", { role: tk("role", role) });

/** "archived" next to the name of an archived operation (nothing for an active one). */
export function badge(op) {
  return ui.isReadOnly(op) ? h("span", { class: "badge tone-grey", title: t("ops.archived_title") }, icon("archive"), t("ops.archived")) : null;
}

const who = (value) => String(value || "").replace(/^human:/, "");

/** "Archived on <date> by <who>: <reason> - read-only", with Unarchive for a lead. */
export function banner(ctx) {
  const op = ctx.op;
  if (!ui.isReadOnly(op)) return null;
  return h("div", { class: "note archived-banner", role: "status" }, icon("archive"),
    h("div", { class: "grow wrap" }, t("archive.banner", { date: fmt.dt(op.archived_at), who: who(op.archived_by), reason: op.archive_reason || "–" })),
    ui.gated(ctx, "lead", ui.button(t("archive.unarchive"), { class: "small", glyph: "refresh", onclick: () => unarchive(ctx, op) }), { ignoreArchive: true }));
}

/** What blocks archiving, as the server names it: running missions, running jobs, undecided actions. */
function blockers(ctx, op, found) {
  const missionLink = (m) => h("a", { href: router.href(["o", op.name, "m", m.id]) }, m.title);
  const sections = [
    ["missions", (found.missions || []).map(missionLink)],
    ["jobs", (found.jobs || []).map((j) => h("span", { class: "mono" }, j.kind))],
    ["actions", (found.actions || []).map((a) => h("a", { href: router.href(["o", op.name, "actions"]) }, `${a.kind}: ${a.summary}`))],
  ].filter(([, items]) => items.length);
  return h("div", { class: "note amber", role: "alert" }, icon("warning"),
    h("div", { class: "grow wrap" }, h("strong", {}, t("archive.busy_title")),
      sections.map(([kind, items]) => h("div", {}, h("div", { class: "faint" }, tk("archive.busy", kind)), h("ul", { class: "list" }, items.map((item) => h("li", {}, item))))),
      h("div", { class: "faint" }, t("archive.busy_hint"))));
}

export function archiveDialog(ctx, op) {
  const reason = h("textarea", { class: "textarea", rows: "3", required: true, minlength: "3", maxlength: "500", autofocus: true, style: { width: "100%" } });
  const result = h("div", {});
  const confirm = ui.button(t("archive.confirm"), { kind: "primary", glyph: "archive" });
  confirm.addEventListener("click", async () => {
    const text = reason.value.trim();
    if (text.length < 3) {
      clear(result, ui.note(t("archive.err_reason"), "amber", "warning"));
      reason.focus();
      return;
    }
    confirm.disabled = true;
    try {
      await api.post(`/api/operations/${op.id}/archive`, { reason: text });
      ui.closeDialog();
      ui.toast(t("archive.done", { name: op.name }));
      await ctx.reload();
    } catch (error) {
      confirm.disabled = false;
      clear(result, error.code === "operation_busy" && error.body ? blockers(ctx, op, error.body.blockers || {}) : ui.errorBox(error));
    }
  });
  ui.dialog({
    title: t("archive.title", { name: op.name }), wide: true,
    body: [ui.note(t("archive.explain"), "", "info"), ui.field(t("archive.reason"), reason, t("archive.reason_help")), result],
    actions: [ui.button(t("action.cancel"), { onclick: ui.closeDialog }), confirm],
  });
}

export async function unarchive(ctx, op) {
  try {
    await api.post(`/api/operations/${op.id}/unarchive`);
    ui.toast(t("archive.undone", { name: op.name }));
    await ctx.reload();
  } catch (error) {
    ui.toast(ui.errorText(error), "error");
  }
}

/** The server's refusal of a deletion: what the operation still holds, and the way out. */
function notEmpty(ctx, op, counts) {
  return h("div", { class: "note amber", role: "alert" }, icon("warning"),
    h("div", { class: "grow wrap" }, h("strong", {}, t("archive.not_empty")),
      h("ul", { class: "list" }, Object.entries(counts || {}).map(([key, n]) => h("li", {}, h("span", { class: "mono" }, fmt.num(n)), " ", tk("archive.held", key)))),
      op.archived_at ? null : ui.button(t("archive.instead"), { class: "small", glyph: "archive", onclick: () => { ui.closeDialog(); archiveDialog(ctx, op); } })));
}

export function deleteDialog(ctx, op) {
  const typed = h("input", { class: "input mono", autocomplete: "off", spellcheck: "false", autofocus: true, style: { width: "100%" }, "aria-label": t("archive.delete_type", { name: op.name }) });
  const result = h("div", {});
  const confirm = ui.button(t("archive.delete_confirm"), { kind: "danger", glyph: "trash", disabled: true });
  typed.addEventListener("input", () => { confirm.disabled = typed.value !== op.name; });
  confirm.addEventListener("click", async () => {
    confirm.disabled = true;
    try {
      await api.del(`/api/operations/${op.id}?confirm=${encodeURIComponent(typed.value)}`);
      ui.closeDialog();
      ui.toast(t("archive.delete_done", { name: op.name }));
      await ctx.reload();
      if (ctx.op && ctx.op.id === op.id) ctx.go([]);
    } catch (error) {
      confirm.disabled = typed.value !== op.name;
      clear(result, error.code === "operation_not_empty" && error.body ? notEmpty(ctx, op, error.body.counts) : ui.errorBox(error));
    }
  });
  ui.dialog({
    title: t("archive.delete_title", { name: op.name }), wide: true,
    body: [ui.note(t("archive.delete_rule"), "amber", "warning"), ui.field(t("archive.delete_type", { name: op.name }), typed), result],
    actions: [ui.button(t("action.cancel"), { onclick: ui.closeDialog }), confirm],
  });
}

/** Row menu of an operation. ``missions`` is its mission count when known: Delete is offered
 *  only for an operation that looks empty (0), the server still decides. */
export function menu(ctx, op, { missions = null } = {}) {
  const lead = ctx.can("lead");
  const admin = ctx.can("admin");
  return ui.menu(t("ops.menu", { name: op.name }), [
    ui.isReadOnly(op)
      ? { label: t("archive.unarchive"), glyph: "refresh", disabled: !lead, title: lead ? null : needs("lead"), onclick: () => unarchive(ctx, op) }
      : { label: t("archive.action"), glyph: "archive", disabled: !lead, title: lead ? null : needs("lead"), onclick: () => archiveDialog(ctx, op) },
    missions === 0 ? { label: t("archive.delete"), glyph: "trash", danger: true, disabled: !admin, title: admin ? null : needs("admin"), onclick: () => deleteDialog(ctx, op) } : null,
  ]);
}

/** The same menu for a screen that does not know the mission count: it starts without Delete and
 *  gains it when the overview says the operation has no missions. */
export function menuLater(ctx, op) {
  const holder = h("span", { class: "menu-holder" }, menu(ctx, op));
  api.get("/api/operations/overview", 10).then((rows) => {
    const row = rows.find((r) => r.id === op.id);
    if (row && row.missions === 0) clear(holder, menu(ctx, op, { missions: 0 }));
  }).catch(() => { /* Delete simply stays out of the menu */ });
  return holder;
}
