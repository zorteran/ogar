// Threat focus of an operation: the actors, techniques and CTI reports coverage is read against.
// The editor replaces the whole focus (PUT); the server checks every id and a 422 names the
// unknown ones.

import * as api from "./api.js";
import { clear, h, icon } from "./dom.js";
import { t } from "./i18n.js";
import * as ui from "./ui.js";

/** "T1059, T1059.001 t1566" -> ["T1059", "T1059.001", "T1566"] (upper case, no empties, no duplicates). */
export const splitTechniques = (text) => [...new Set(String(text || "").split(/[\s,;]+/).map((x) => x.trim().toUpperCase()).filter(Boolean))];

/**
 * Editor dialog. ``reports`` is the list of CTI report nodes already known on the screen (props.sha256,
 * props.title); without it the dialog loads them itself.
 */
export function focusDialog(ctx, reports) {
  const base = `/api/operations/${ctx.op.id}`;
  const body = h("div", { class: "col", style: { gap: "12px" } }, ui.spinner(t("state.loading")));
  const foot = h("div", { class: "row" });
  const dlg = ui.dialog({ title: t("focus.title"), wide: true, body, actions: foot });
  const cancel = ui.button(t("action.cancel"), { onclick: dlg.close });
  clear(foot, cancel);

  Promise.all([
    api.get(`${base}/focus`, 0),
    reports ? Promise.resolve(reports) : api.get(`${base}/intel`, 30).then((data) => data.reports || []),
  ]).then(([focus, known]) => build(focus, known), (error) => clear(body, ui.errorBox(error)));

  function build(focus, known) {
    const actors = new Map((focus.actors || []).map((a) => [a.id, a.name]));
    for (const id of focus.actor_ids || []) if (!actors.has(id)) actors.set(id, "");
    const ticked = new Set(focus.report_ids || []);
    const slot = h("div", { "aria-live": "polite" });

    // actors: chosen ones as removable chips, a search over the local ATT&CK groups
    const chosen = h("div", { class: "row wrapping", style: { gap: "4px" } });
    const found = h("ul", { class: "list focus-found", "aria-label": t("focus.actor_results") });
    const search = h("input", { class: "input", type: "search", maxlength: "64", placeholder: t("focus.actor_search"), "aria-label": t("focus.actor_search"), autocomplete: "off", spellcheck: "false", style: { width: "100%" } });
    const paintChosen = () => clear(chosen, actors.size
      ? [...actors].map(([id, name]) => h("span", { class: "chip" }, icon("user"), h("span", { class: "mono" }, id), name ? ` ${name}` : "",
        h("button", { class: "ref", type: "button", "aria-label": t("focus.actor_remove", { id }), onclick: () => { actors.delete(id); paintChosen(); } }, "✕")))
      : h("span", { class: "muted" }, t("focus.no_actors")));
    let timer = null;
    let seq = 0;
    const lookup = async () => {
      const mine = ++seq;
      const q = search.value.trim();
      if (!q) return clear(found);
      try {
        const rows = await api.get(`/api/attack/actors?q=${encodeURIComponent(q)}&limit=12`, 60);
        if (mine !== seq) return;
        clear(found, rows.length ? rows.map((a) => h("li", {}, h("span", { class: "mono" }, a.id), h("div", { class: "grow wrap" }, a.name),
          actors.has(a.id) ? ui.tag(t("focus.actor_added"), "green", "check")
            : ui.button(t("focus.actor_add"), { class: "small", onclick: () => { actors.set(a.id, a.name); paintChosen(); lookup(); } })))
          : h("li", { class: "muted" }, t("focus.actor_none")));
      } catch (error) {
        if (mine === seq) clear(found, ui.errorBox(error));
      }
    };
    search.addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(lookup, 300); });
    paintChosen();

    const techniques = h("textarea", { class: "textarea mono", rows: "2", spellcheck: "false", placeholder: "T1059, T1566.001", style: { width: "100%" } });
    techniques.value = (focus.technique_ids || []).join(", ");

    const reportList = known.length
      ? h("div", { class: "col", style: { gap: "6px" }, role: "group", "aria-label": t("focus.reports") }, known.map((r) => ui.check(h("span", { class: "wrap" }, r.props.title), {
        ariaLabel: r.props.title, checked: ticked.has(r.props.sha256),
        onchange: (event) => { if (event.target.checked) ticked.add(r.props.sha256); else ticked.delete(r.props.sha256); },
      })))
      : h("div", { class: "muted" }, t("focus.no_reports"));

    const save = async () => {
      slot.replaceChildren();
      save.button.disabled = true;
      try {
        await api.put(`${base}/focus`, { actor_ids: [...actors.keys()], technique_ids: splitTechniques(techniques.value), report_ids: [...ticked] });
        dlg.close();
        ctx.toast(t("focus.saved"));
        ctx.refresh(base);
      } catch (error) {
        save.button.disabled = false;
        slot.replaceChildren(ui.errorBox(error)); // 422 names the ids the server does not know
      }
    };
    save.button = ui.button(t("action.save"), { kind: "primary", glyph: "check", onclick: save });

    clear(body,
      ui.note(t("focus.intro"), "", "info"),
      h("div", { class: "field" }, h("span", { class: "label" }, t("focus.actors")), chosen, search, found, h("span", { class: "help" }, t("focus.actors_help"))),
      ui.field(t("focus.techniques"), techniques, t("focus.techniques_help")),
      h("div", { class: "field" }, h("span", { class: "label" }, t("focus.reports")), reportList),
      slot);
    clear(foot, cancel, save.button);
  }
  return dlg;
}

/** Button that opens the editor (analyst role). */
export function focusButton(ctx, reports, attrs = {}) {
  return ui.gated(ctx, "analyst", ui.button(t("focus.edit"), { glyph: "intel", onclick: () => focusDialog(ctx, reports), ...attrs }));
}
