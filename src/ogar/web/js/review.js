// Analyst review of a finding (ADR-016): the badge, the panel block and the dialog. A review is a
// label on the finding's identity in the environment; it hides nothing. Fact drafts chosen in
// the dialog are saved as proposals and are not context until someone accepts them.

import * as api from "./api.js";
import { emit } from "./bus.js";
import { h } from "./dom.js";
import { fmt, t, tk } from "./i18n.js";
import * as ui from "./ui.js";

export const VERDICTS = ["confirmed", "false_positive", "benign"];

/** Badge with the verdict; reviewer, date and reason on hover. Nothing for an unreviewed finding. */
export function reviewBadge(review) {
  if (!review) return null;
  const node = ui.badge("review", review.verdict);
  node.title = t("review.badge_title", { reviewer: review.reviewer, when: fmt.dt(review.created_at), reason: review.reason });
  return node;
}

/** Block for the finding panel: verdict, who, when and why. */
export function reviewBlock(review) {
  return h("div", {},
    h("h3", { class: "title", style: { "margin-bottom": "4px" } }, t("review.panel")),
    review
      ? h("div", { class: "col", style: { gap: "6px" } },
        h("div", { class: "row wrapping" }, reviewBadge(review), ui.actor(review.reviewer), ui.time(review.created_at, "dt")),
        h("p", { class: "prose wrap" }, review.reason),
        h("div", { class: "faint" }, t("review.panel_note")))
      : h("div", { class: "muted" }, t("review.none")));
}

const draftKey = (d) => `${d.subject_kind}\u0000${d.subject}`;

/** Dialog: verdict, reason and (for false positive / expected) the fact drafts offered by the API. */
export function reviewDialog(ctx, finding) {
  const op = ctx.op;
  const base = `/api/operations/${op.id}/findings/${encodeURIComponent(finding.id)}`;
  let verdict = finding.review ? finding.review.verdict : "false_positive";
  const reason = h("textarea", { class: "textarea", rows: "3", maxlength: "500", required: true, placeholder: t("review.reason_placeholder"), autofocus: true });
  const slot = h("div");
  const draftsBox = h("div", { class: "col", style: { gap: "6px" }, "aria-live": "polite" });
  const checked = new Set(); // draftKey of the drafts the analyst ticked
  let offered = [];
  let loadedFor = null;
  let timer = null;
  let dialog = null;
  let submit = null;
  let draftsSection = null;

  const fetchDrafts = (text) => api.get(`${base}/fact-drafts?reason=${encodeURIComponent(text)}`, 0);

  const paintDrafts = (state) => {
    draftsSection.hidden = verdict === "confirmed";
    if (verdict === "confirmed") return;
    if (state === "loading") return draftsBox.replaceChildren(h("div", { class: "muted" }, t("review.drafts_loading")));
    if (state === "error") return draftsBox.replaceChildren(h("div", { class: "muted" }, t("review.drafts_none")));
    if (!reason.value.trim()) return draftsBox.replaceChildren(h("div", { class: "muted" }, t("review.drafts_need_reason")));
    if (!offered.length) return draftsBox.replaceChildren(h("div", { class: "muted" }, t("review.drafts_none")));
    draftsBox.replaceChildren(h("ul", { class: "list" }, offered.map((d) => h("li", {},
      h("label", { class: "check", style: { "align-items": "flex-start" } },
        h("input", { type: "checkbox", checked: checked.has(draftKey(d)), onchange: (event) => { if (event.target.checked) checked.add(draftKey(d)); else checked.delete(draftKey(d)); } }),
        h("span", { class: "col", style: { gap: "2px" } },
          h("span", { class: "row wrapping" }, h("span", { class: "chip" }, tk("knowledge.kind", d.subject_kind)), h("span", { class: "mono wrap" }, d.subject)),
          h("span", { class: "muted wrap" }, d.statement)))))));
  };

  const loadDrafts = async () => {
    const text = reason.value.trim();
    draftsSection.hidden = verdict === "confirmed";
    if (verdict === "confirmed" || !text) return paintDrafts();
    // unchanged text: leave the ticked list alone (a repaint on blur would swallow the click that caused it)
    if (text === loadedFor) return;
    paintDrafts("loading");
    try {
      const drafts = await fetchDrafts(text);
      if (reason.value.trim() !== text) return; // changed while loading: a newer call follows
      offered = drafts;
      loadedFor = text;
      paintDrafts();
    } catch {
      offered = [];
      loadedFor = null;
      paintDrafts("error");
    }
  };

  const choices = h("div", { class: "col", style: { gap: "6px" }, role: "radiogroup", "aria-label": t("review.verdict") },
    VERDICTS.map((value) => h("label", { class: "check", style: { "align-items": "flex-start" } },
      h("input", { type: "radio", name: "review-verdict", value, checked: value === verdict, onchange: () => { verdict = value; loadDrafts(); } }),
      h("span", { class: "col", style: { gap: "2px" } }, h("span", {}, ui.badge("review", value)), h("span", { class: "muted" }, t(`review.desc.${value}`))))));

  reason.addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(loadDrafts, 400); });
  reason.addEventListener("blur", () => { clearTimeout(timer); loadDrafts(); });

  const send = async () => {
    slot.replaceChildren();
    const text = reason.value.trim();
    if (!text) return slot.replaceChildren(ui.errorBox(new Error(t("review.err_reason"))));
    submit.disabled = true;
    try {
      const body = { verdict, reason: text, facts: [] };
      if (verdict !== "confirmed" && checked.size) {
        // indexes refer to the drafts the API offers for exactly this reason: ask again for the final text
        const fresh = await fetchDrafts(text);
        body.facts = fresh.map((d, index) => (checked.has(draftKey(d)) ? index : -1)).filter((index) => index >= 0);
      }
      const result = await api.post(`${base}/review`, body);
      dialog.close();
      const proposed = (result.proposed_facts || []).length;
      ctx.toast(proposed ? t("review.saved_facts", { n: proposed }) : t("review.saved"));
      emit("refresh", "/api/");
    } catch (error) {
      submit.disabled = false;
      slot.replaceChildren(ui.errorBox(error));
    }
  };
  submit = ui.button(t("review.submit"), { kind: "primary", onclick: send });

  draftsSection = h("div", { class: "col", style: { gap: "6px" } },
    h("h3", { class: "title" }, t("review.drafts")),
    ui.note(t("review.drafts_note"), "", "knowledge"),
    draftsBox);
  dialog = ui.dialog({
    title: t("review.title"),
    wide: true,
    body: h("div", { class: "col", style: { gap: "12px" } },
      h("strong", { class: "wrap" }, finding.props.title),
      ui.note(t("review.intro", { env: op.environment, actor: ctx.session.actor }), "", "info"),
      h("div", { class: "field" }, h("label", {}, t("review.verdict")), choices),
      ui.field(t("review.reason"), reason, t("review.reason_help")),
      draftsSection,
      slot),
    actions: [ui.button(t("action.cancel"), { onclick: () => dialog.close() }), submit],
  });
  paintDrafts();
  loadDrafts();
  return dialog;
}
