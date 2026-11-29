// Detection engineering review: candidates from findings through validation, backtest and
// emulation to the rules repository. Publishing and emulation requests only queue action requests
// (approved on the Actions screen); the stage is changed here by an analyst.

import * as api from "../api.js";
import { emit } from "../bus.js";
import { clear, h, icon } from "../dom.js";
import { fmt, t, tk } from "../i18n.js";
import { markdown } from "../md.js";
import * as ui from "../ui.js";

const STAGES = ["requirements", "build", "tuning", "runbook", "production"];
const short = (id) => String(id || "").replace(/-/g, "").slice(0, 8);
const list = (value) => (Array.isArray(value) ? value : []);
const percent = (value) => (value === null || value === undefined ? "–" : `${fmt.num(Math.round(value * 10) / 10)} %`);
const hours = (value) => (value === null || value === undefined ? "–" : `${fmt.num(value)} h`);

function yesNo(value) {
  return value ? ui.tag(t("detections.yes"), "green", "check") : ui.tag(t("detections.no"), "grey", "blocked");
}

function published(value) {
  if (value === "executed") return ui.tag(t("detections.repo.executed"), "green", "checks");
  if (value === "pending") return ui.tag(t("detections.repo.pending"), "amber", "clock");
  return ui.tag(t("detections.repo.none"), "grey", "dots");
}

function validated(value) {
  return value ? ui.tag(t("detections.valid"), "green", "check") : ui.tag(t("detections.invalid"), "red", "cross");
}

function alertsCell(value) {
  if (value === null || value === undefined) return h("span", { class: "faint mono", title: t("detections.alerts_unknown") }, "–");
  return h("span", { class: "mono" }, fmt.num(value));
}

/** Review rows (guarded SIEM query) joined with candidate nodes by their 8-character ref. */
function join(review, nodes) {
  const byRef = new Map();
  for (const rule of review ? review.rules : []) byRef.set(rule.candidate, { ref: rule.candidate, rule, node: null });
  for (const node of nodes) {
    const entry = byRef.get(node.ref) || { ref: node.ref, rule: null, node: null };
    entry.node = node;
    byRef.set(node.ref, entry);
  }
  return [...byRef.values()];
}

const titleOf = (e) => (e.node && e.node.props.title) || (e.rule && e.rule.title) || e.ref;
const stageOf = (e) => (e.rule && e.rule.stage) || (e.node && e.node.props.stage) || "";
const kindOf = (e) => (e.rule && e.rule.kind) || (e.node && e.node.props.kind) || "";
const missionTitle = (e, titles) => (e.rule && e.rule.mission) || (e.node && titles[e.node.mission_id]) || "";

// ---------------------------------------------------------------- indicators

function indicatorsPanel(review, error) {
  if (error) return ui.panel(t("detections.indicators"), ui.errorBox(error));
  const i = review.indicators;
  return ui.panel(t("detections.indicators"), [
    h("div", { class: "steps", role: "list", "aria-label": t("detections.pipeline") }, STAGES.map((stage, index) =>
      h("div", { class: ["step", i.by_stage[stage] ? "done" : ""], role: "listitem" }, `${index + 1}. ${tk("stage", stage)} · ${fmt.num(i.by_stage[stage] || 0)}`))),
    h("div", { class: "stats", style: { "margin-top": "12px" } },
      ui.stat(t("detections.stat.rules"), fmt.num(i.rules)),
      ui.stat(t("detections.stat.validated"), percent(i.pct_validated)),
      ui.stat(t("detections.stat.tests"), percent(i.pct_with_tests)),
      ui.stat(t("detections.stat.triage"), percent(i.pct_with_triage_guide)),
      ui.stat(t("detections.stat.detected"), percent(i.pct_emulation_detected)),
      ui.stat(t("detections.stat.never_emulated"), percent(i.pct_never_emulated)),
      ui.stat(t("detections.stat.repository"), percent(i.pct_in_repository)),
      ui.stat(t("detections.stat.hours"), hours(i.mean_hours_hypothesis_to_candidate)),
      ui.stat(t("detections.stat.fp_rate"), i.mean_fp_rate_from_feedback === null || i.mean_fp_rate_from_feedback === undefined ? "–" : fmt.pct(i.mean_fp_rate_from_feedback))),
    i.alerts_visible ? null : h("div", { style: { "margin-top": "12px" } }, ui.note([ui.blind(t("detections.alerts_blind_tag")), " ", t("detections.alerts_blind")], "violet", "eyeoff")),
  ]);
}

// ---------------------------------------------------------------- publishing

/** Queue the repository change (and optionally a disabled Kibana rule): creates requests, nothing runs. */
function publishDialog(ctx, entry) {
  const node = entry.node;
  const base = `/api/operations/${ctx.op.id}`;
  const slot = h("div", { "aria-live": "polite" });
  const body = h("div", { class: "col", style: { gap: "12px" } }, ui.spinner(t("state.loading")));
  let dialog = null;
  let submit = null;
  let space = null;
  const close = () => dialog.close();

  /** What publishing can do here is known before the click: the form, or why there is none. */
  const build = (options) => {
    const missing = list(options.missing_actions);
    if (missing.length) {
      clear(body, h("strong", { class: "wrap" }, titleOf(entry)),
        ui.note([h("strong", {}, t("detections.publish_missing", { actions: missing.join(", ") })), " ", t("detections.publish_missing_help")], "amber", "lock"),
        h("div", { class: "row wrapping" }, missing.map((kind) => h("span", { class: "chip mono" }, kind))));
      clear(dialog.box.querySelector(".dialog-foot"), ui.button(t("action.close"), { onclick: close }),
        ui.linkButton(t("detections.publish_change_scope"), ctx.href("dashboard"), { kind: "primary", glyph: "field", onclick: () => ui.closeDialog() }));
      return;
    }
    const reasons = [];
    if (!options.kibana_rule_create_allowed) reasons.push(t("detections.publish_kibana_scope"));
    if (!options.kibana_writer_configured) reasons.push(t("detections.publish_kibana_writer"));
    const spaces = list(options.kibana_spaces);
    if (options.kibana_rule_create_allowed && options.kibana_writer_configured && !spaces.length) reasons.push(t("detections.publish_kibana_spaces"));
    space = ui.select([{ value: "", label: t("detections.publish_space_none") }, ...spaces.map((name) => ({ value: name, label: name }))], "", () => {}, { disabled: reasons.length > 0 });
    clear(body, h("strong", { class: "wrap" }, titleOf(entry)),
      ui.note(t("detections.publish_note", { actor: ctx.session.actor, repo: options.repo_action || "repo.commit" }), "", "info"),
      ui.field(t("detections.publish_space"), space, t("detections.publish_space_help")),
      reasons.length ? ui.note([h("strong", {}, t("detections.publish_no_kibana")), " ", reasons.join(" ")], "amber", "warning") : null,
      slot);
    submit = ui.button(t("detections.publish_submit"), { kind: "primary", glyph: "actions", onclick: send });
    clear(dialog.box.querySelector(".dialog-foot"), ui.button(t("action.cancel"), { onclick: close }), submit);
  };
  const done = (rows) => {
    emit("refresh", "/api/"); // the pending count in the rail
    ctx.toast(t("detections.publish_queued", { n: rows.length }));
    clear(body, ui.note(t("detections.publish_result", { n: rows.length }), "green", "check"),
      h("ul", { class: "list" }, rows.map((row) => h("li", {}, h("span", { class: "fg-amber" }, icon("clock")),
        h("div", { class: "grow" }, h("a", { href: ctx.href("actions", { a: row.id }), onclick: () => ui.closeDialog() }, row.summary), h("div", { class: "faint mono" }, row.kind))))));
    clear(dialog.box.querySelector(".dialog-foot"),
      ui.button(t("action.close"), { onclick: () => dialog.close() }),
      ui.linkButton(t("detections.publish_open_actions"), ctx.href("actions"), { kind: "primary", glyph: "actions", onclick: () => ui.closeDialog() }));
  };
  const send = async () => {
    slot.replaceChildren();
    submit.disabled = true;
    try {
      const rows = await api.post(`${base}/detections/${encodeURIComponent(entry.ref)}/publish`, { mission_id: node.mission_id, kibana_space: space.value.trim() || null });
      done(rows);
    } catch (error) {
      submit.disabled = false;
      slot.replaceChildren(ui.errorBox(error)); // a known code is translated, else the server's detail
    }
  };
  dialog = ui.dialog({ title: t("detections.publish_title"), wide: true, body, actions: [ui.button(t("action.cancel"), { onclick: close })] });
  api.get(`${base}/detections/publish-options`, 0).then(build, (error) => clear(body, ui.errorBox(error)));
  return dialog;
}

const publishButton = (ctx, entry, attrs = {}) => ui.gated(ctx, "analyst", ui.button(t("detections.publish"), { glyph: "actions", ...attrs,
  onclick: (event) => { event.stopPropagation(); publishDialog(ctx, entry); } }));

// ---------------------------------------------------------------- emulation request

/** Does a lab host fit a test? (no platform listed on the test = any) */
const platformFits = (test, host) => !list(test.platforms).length || list(test.platforms).some((p) => String(p).toLowerCase() === String(host.platform).toLowerCase());

/** Ask for an emulation test of a candidate: allowlist and scope are checked at once and a pending
 *  action is created; nothing runs until a lead approves it on the Actions screen. */
function emulationDialog(ctx, entry, techniqueIds) {
  const base = `/api/operations/${ctx.op.id}`;
  const technique = list(techniqueIds)[0] || "";
  const body = h("div", { class: "col", style: { gap: "12px" } }, ui.spinner(t("state.loading")));
  const slot = h("div", { "aria-live": "polite" });
  const foot = h("div", { class: "row" });
  const dlg = ui.dialog({ title: t("detections.emu_title"), wide: true, body, actions: foot });
  const chosen = { test: null, host: "", args: {} };
  let options = null;
  let submit = null;

  const paintFoot = (extra) => clear(foot, ui.button(t("action.cancel"), { onclick: dlg.close }), extra || null);

  Promise.resolve().then(() => api.get(`${base}/emulation/options`, 0)).then((found) => {
    options = found;
    if (!options.allowed) {
      clear(body, ui.note([h("strong", {}, t("detections.emu_not_allowed")), " ", t("detections.emu_not_allowed_help")], "amber", "lock"));
      clear(foot, ui.button(t("action.close"), { onclick: dlg.close }), ui.linkButton(t("detections.publish_change_scope"), ctx.href("dashboard"), { kind: "primary", glyph: "field", onclick: () => ui.closeDialog() }));
      return;
    }
    if (!list(options.hosts).length) {
      clear(body, ui.note(t("detections.emu_no_hosts"), "amber", "warning"));
      paintFoot();
      return;
    }
    build();
  }, (error) => { clear(body, ui.errorBox(error)); paintFoot(); });

  function build() {
    const filter = h("input", { class: "input", type: "search", maxlength: "100", placeholder: t("detections.emu_filter"), "aria-label": t("detections.emu_filter"), autocomplete: "off", spellcheck: "false", style: { width: "100%" } });
    const anyTechnique = ui.check(t("detections.emu_all_techniques"), { checked: !technique, disabled: !technique });
    const listBox = h("div", { class: "col", style: { gap: "6px" }, role: "radiogroup", "aria-label": t("detections.emu_tests") });
    const form = h("div", { class: "col", style: { gap: "12px" } });
    let timer = null;
    let results = [];

    const paintForm = () => {
      const test = results.find((x) => x.guid === chosen.test);
      if (!test) return clear(form);
      const hosts = list(options.hosts);
      const fitting = hosts.filter((host) => platformFits(test, host));
      if (!fitting.some((host) => host.name === chosen.host)) chosen.host = fitting.length ? fitting[0].name : "";
      const hostSelect = ui.select(hosts.map((host) => ({ value: host.name, label: `${host.name} (${host.platform})${platformFits(test, host) ? "" : ` – ${t("detections.emu_platform_mismatch")}`}` })), chosen.host, (value) => { chosen.host = value; paintSubmit(); }, { "aria-label": t("detections.emu_host") });
      for (const option of hostSelect.options) option.disabled = !fitting.some((host) => host.name === option.value);
      const inputs = list(test.arguments).map((arg) => {
        const input = h("input", { class: "input mono", value: String(arg.default ?? ""), autocomplete: "off", spellcheck: "false", style: { width: "100%" } });
        input.addEventListener("input", () => { chosen.args[arg.name] = input.value; });
        chosen.args[arg.name] = input.value;
        return ui.field(arg.name, input, arg.description || null);
      });
      clear(form,
        h("h3", { class: "title" }, t("detections.emu_selected", { name: test.name })),
        test.elevation_required && !options.elevation_allowed ? ui.note(t("detections.emu_elevation_blocked"), "red", "cross") : null,
        test.has_prerequisites ? ui.note(t("detections.emu_prereq"), "amber", "warning") : null,
        test.fetches_remote ? ui.note(t("detections.emu_fetches_note"), "amber", "warning") : null,
        fitting.length ? null : ui.note(t("detections.emu_no_fitting_host"), "amber", "warning"),
        ui.field(t("detections.emu_host"), hostSelect),
        inputs.length ? h("div", { class: "col", style: { gap: "8px" } }, h("h3", { class: "title" }, t("detections.emu_arguments")), inputs) : h("div", { class: "faint" }, t("detections.emu_no_arguments")),
        ui.note(t("detections.emu_note", { actor: ctx.session.actor }), "", "info"));
      paintSubmit();
    };

    const paintSubmit = () => {
      const test = results.find((x) => x.guid === chosen.test);
      submit = ui.button(t("detections.emu_submit"), { kind: "primary", glyph: "play", onclick: send, disabled: !test || !chosen.host || (test.elevation_required && !options.elevation_allowed) });
      paintFoot(submit);
    };

    const paintList = () => {
      clear(listBox, results.length ? results.map((test) => ui.check(h("span", { class: "col", style: { gap: "2px" } },
        h("span", { class: "row wrapping" }, h("strong", { class: "wrap" }, test.name), ui.technique(test.technique_id, ctx.op.name)),
        h("span", { class: "row wrapping faint" }, list(test.platforms).map((p) => h("span", { class: "chip" }, p)), h("span", { class: "chip mono" }, test.executor || "–"),
          test.elevation_required ? ui.tag(t("detections.emu_elevation"), "amber", "lock") : null,
          test.has_prerequisites ? ui.tag(t("detections.emu_has_prereq"), "amber", "warning") : null,
          test.fetches_remote ? ui.tag(t("detections.emu_fetches"), "amber", "warning") : null)), {
        type: "radio", name: "emu-test", value: test.guid, style: { "align-items": "flex-start" },
        ariaLabel: [test.name, `(${test.technique_id})`, test.has_prerequisites ? t("detections.emu_has_prereq") : "", test.fetches_remote ? t("detections.emu_fetches") : ""].filter(Boolean).join(" "),
        checked: chosen.test === test.guid, onchange: () => { chosen.test = test.guid; paintForm(); },
      })) : h("div", { class: "muted" }, t("detections.emu_no_tests")));
    };

    const load = async () => {
      const q = filter.value.trim();
      const tech = technique && !anyTechnique.querySelector("input").checked ? technique : "";
      if (!tech && !q) { results = []; paintList(); return; }
      clear(listBox, ui.spinner(t("state.loading")));
      try {
        const params = new URLSearchParams();
        if (tech) params.set("technique", tech);
        if (q) params.set("q", q);
        results = await api.get(`${base}/emulation/tests?${params}`, 60);
      } catch (error) {
        results = [];
        return clear(listBox, ui.errorBox(error));
      }
      if (!results.some((x) => x.guid === chosen.test)) chosen.test = null;
      paintList();
      paintForm();
    };
    filter.addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(load, 350); });
    anyTechnique.querySelector("input").addEventListener("change", load);

    clear(body,
      h("strong", { class: "wrap" }, titleOf(entry)),
      ui.note(technique ? t("detections.emu_intro", { technique }) : t("detections.emu_intro_none"), "", "info"),
      h("div", { class: "row wrapping" }, filter, anyTechnique),
      listBox, form, slot);
    paintFoot();
    load();
  }

  async function send() {
    slot.replaceChildren();
    submit.disabled = true;
    try {
      const row = await api.post(`${base}/detections/${encodeURIComponent(entry.ref)}/emulation`, { test: chosen.test, host: chosen.host, arguments: chosen.args });
      emit("refresh", "/api/");
      ctx.toast(t("detections.emu_queued_toast"));
      clear(body, ui.note([h("strong", {}, t("detections.emu_queued")), " ", t("detections.emu_queued_help")], "green", "check"),
        h("ul", { class: "list" }, h("li", {}, h("span", { class: "fg-amber" }, icon("clock")), h("div", { class: "grow" }, h("a", { href: ctx.href("actions", { a: row.id }), onclick: () => ui.closeDialog() }, row.summary), h("div", { class: "faint mono" }, row.kind)))));
      clear(foot, ui.button(t("action.close"), { onclick: dlg.close }), ui.linkButton(t("detections.publish_open_actions"), ctx.href("actions", { a: row.id }), { kind: "primary", glyph: "actions", onclick: () => ui.closeDialog() }));
    } catch (error) {
      submit.disabled = false;
      slot.replaceChildren(ui.errorBox(error));
    }
  }
  return dlg;
}

// ---------------------------------------------------------------- stage and rule (candidate detail)

/** Lifecycle stage of a candidate, changeable by an analyst (audited by the server). */
function stagePanel(ctx, entry, detail) {
  const base = `/api/operations/${ctx.op.id}`;
  const slot = h("div", { "aria-live": "polite" });
  const select = ui.select(STAGES.map((stage) => ({ value: stage, label: tk("stage", stage) })), detail.stage, async (value) => {
    if (value === detail.stage) return;
    select.disabled = true;
    slot.replaceChildren();
    try {
      await api.put(`${base}/detections/${encodeURIComponent(entry.ref)}/stage`, { stage: value });
      ctx.toast(t("detections.stage_saved", { stage: tk("stage", value) }));
      ctx.refresh(base);
    } catch (error) {
      select.disabled = !ctx.can("analyst");
      select.value = detail.stage;
      slot.replaceChildren(ui.errorBox(error));
    }
  }, { "aria-label": t("detections.stage_select") });
  ui.gated(ctx, "analyst", select);
  return ui.panel(t("detections.stage"), h("div", { class: "col", style: { gap: "8px" } },
    ui.field(t("detections.stage_select"), select), h("div", { class: "faint" }, t("detections.stage_help")), slot));
}

function ruleSection(detail) {
  const parts = [];
  if (isText(detail.rule_toml)) parts.push(h("div", {}, h("div", { class: "faint", style: { "margin-bottom": "4px" } }, t("detections.rule_toml")), ui.code(detail.rule_toml, { nowrap: true, label: t("detections.rule_toml") })));
  else if (isText(detail.rule_text)) parts.push(h("div", {}, h("div", { class: "faint", style: { "margin-bottom": "4px" } }, detail.rule_path || t("detections.rule_text")), ui.code(detail.rule_text, { nowrap: true, label: t("detections.rule_text") })));
  if (detail.kibana_rule) parts.push(h("div", {}, h("div", { class: "faint", style: { "margin-bottom": "4px" } }, t("detections.kibana_rule")), ui.json(detail.kibana_rule, { label: t("detections.kibana_rule") })));
  if (!parts.length) return ui.panel(t("detections.rule"), h("div", { class: "muted" }, t("detections.no_rule")));
  return ui.panel(t("detections.rule"), h("div", { class: "col", style: { gap: "12px" } }, parts));
}

const isText = (value) => typeof value === "string" && value !== "";

function guideSection(detail) {
  if (!isText(detail.triage_guide)) return null;
  return ui.panel(t("detections.triage_guide"), markdown(detail.triage_guide));
}

function notesSection(detail) {
  const notes = list(detail.validation && detail.validation.notes);
  if (!notes.length) return null;
  return ui.panel(t("detections.validation_notes"), h("ul", { class: "list" }, notes.map((text) => h("li", {}, h("span", { class: "fg-blue" }, icon("info")), h("div", { class: "grow wrap" }, text)))));
}

// ---------------------------------------------------------------- drawer sections

function validationSection(validation) {
  if (!validation) return ui.panel(t("detections.validation"), h("div", { class: "muted" }, t("detections.no_validation")));
  const checks = list(validation.checks), errors = list(validation.errors), skipped = list(validation.skipped);
  return ui.panel(t("detections.validation"), [
    h("div", { style: { "margin-bottom": "8px" } }, validation.ok ? ui.tag(t("detections.validation_ok"), "green", "check") : ui.tag(t("detections.validation_failed"), "red", "cross")),
    h("ul", { class: "list" },
      checks.map((text) => h("li", {}, h("span", { class: "fg-green" }, icon("check", t("detections.check_passed"))), h("div", { class: "grow wrap" }, text))),
      errors.map((text) => h("li", {}, h("span", { class: "fg-red" }, icon("cross", t("detections.check_error"))), h("div", { class: "grow wrap fg-red" }, text))),
      skipped.map((text) => h("li", {}, h("span", { class: "fg-grey" }, icon("blocked", t("detections.check_skipped"))), h("div", { class: "grow wrap muted" }, h("span", { class: "faint" }, `${t("detections.skipped")}: `), text)))),
    !checks.length && !errors.length && !skipped.length ? h("div", { class: "muted" }, t("detections.no_checks")) : null,
  ]);
}

function backtestSection(ctx, backtest) {
  if (!backtest) return ui.panel(t("detections.backtest"), h("div", { class: "muted" }, t("detections.no_backtest")));
  const byDay = list(backtest.by_day);
  return ui.panel(t("detections.backtest"), [
    backtest.truncated ? h("div", { style: { "margin-bottom": "8px" } }, ui.note(t("detections.truncated"), "amber", "warning")) : null,
    ui.kv([
      [t("detections.bt.window"), h("span", { class: "mono" }, fmt.window(backtest.window_from, backtest.window_to))],
      [t("detections.bt.total"), h("span", { class: "mono" }, fmt.num(backtest.total_hits))],
      [t("detections.bt.on_entities"), h("span", { class: "mono" }, fmt.num(backtest.hits_on_finding_entities))],
      [t("detections.bt.other"), h("span", { class: "mono" }, fmt.num(backtest.other_hits))],
      [t("detections.bt.fp_ratio"), h("span", { class: "mono" }, backtest.fp_ratio === null || backtest.fp_ratio === undefined ? "–" : fmt.pct(backtest.fp_ratio))],
      [t("detections.bt.fires"), yesNo(backtest.fires_on_attack)],
      [t("detections.bt.quiet"), yesNo(backtest.quiet_on_baseline)],
      byDay.length ? [t("detections.bt.by_day"), h("span", { class: "row wrapping" }, byDay.map(([day, n]) => h("span", { class: "chip mono" }, `${day}: ${fmt.num(n)}`)))] : null,
      backtest.note ? [t("detections.bt.note"), h("span", { class: "muted wrap" }, backtest.note)] : null,
      list(backtest.proposed_exclusions).length ? [t("detections.bt.exclusions"), h("ul", { class: "list" }, backtest.proposed_exclusions.map((x) => h("li", {}, h("span", { class: "mono wrap" }, typeof x === "string" ? x : JSON.stringify(x)))))] : null,
      backtest.ledger_id ? [t("detections.bt.ledger"), h("a", { class: "mono", href: ctx.href("ledger", { row: backtest.ledger_id }) }, short(backtest.ledger_id))] : null,
    ]),
  ]);
}

function emulationSection(ctx, results) {
  return ui.panel(t("detections.emulation"), !results.length ? h("div", { class: "muted" }, t("detections.no_emulation")) : h("ul", { class: "list" }, results.map((r) => {
    const p = r.props;
    return h("li", {}, h("div", { class: "grow col" },
      h("div", { class: "row wrapping" }, ui.badge("emulation", p.verdict), h("span", { class: "wrap" }, p.test_name || "–"), p.technique_id ? ui.technique(p.technique_id, ctx.op.name) : null),
      h("div", { class: "row wrapping faint" },
        p.host ? h("span", { class: "chip mono" }, icon("host"), p.host) : null,
        h("span", {}, `${t("detections.em.hits")}: `, h("b", { class: "mono" }, fmt.num(p.hits))),
        p.started_at ? h("span", { class: "mono" }, `${fmt.dt(p.started_at)} → ${fmt.time(p.finished_at)}`) : null,
        p.action_id ? h("a", { href: ctx.href("actions", { a: p.action_id }) }, t("detections.em.action")) : null),
      p.note ? h("div", { class: "muted wrap" }, p.note) : null));
  })));
}

function feedbackSection(rows) {
  if (!rows.length) return null;
  return ui.panel(t("detections.feedback"), h("ul", { class: "list" }, rows.map((r) => {
    const p = r.props;
    return h("li", {}, h("div", { class: "grow col" },
      h("div", { class: "row wrapping" },
        p.verdict === "true_positive" ? ui.tag(t("detections.fb.tp"), "red", "diamond") : ui.tag(t("detections.fb.fp"), "grey", "blocked"),
        h("span", { class: "mono" }, `× ${fmt.num(p.count)}`), ui.actor(p.author), ui.time(r.created_at)),
      p.comment ? h("div", { class: "muted wrap" }, p.comment) : null));
  })));
}

function fileBody(path, text) {
  return /\.(md|markdown)$/i.test(path) ? markdown(text) : ui.code(text, { nowrap: true, label: path });
}

function artifactsSection(ctx, refs) {
  const entries = Object.entries(refs || {});
  if (!entries.length) return ui.panel(t("detections.artifacts"), h("div", { class: "muted" }, t("detections.no_artifacts")));
  const picked = ctx.q.f !== undefined && ctx.q.f !== "" ? Number(ctx.q.f) : null;
  const chosen = picked !== null && picked >= 0 && picked < entries.length ? entries[picked] : null;
  const viewer = chosen ? ui.loader(
    () => api.get(`/api/artifacts/${encodeURIComponent(chosen[1])}`, 300),
    (text) => h("div", { class: "col" },
      h("div", { class: "row" }, h("span", { class: "mono faint wrap grow" }, chosen[0]),
        ui.button(t("action.download"), { class: "small", glyph: "download", onclick: () => ui.saveText(chosen[0].split("/").pop(), text) })),
      fileBody(chosen[0], text)),
    {
      lines: 4,
      onError: (error) => (error.status === 404 ? ui.note(t("detections.file_missing", { ref: chosen[1].slice(0, 12) }), "amber", "warning")
        : error.status === 415 ? ui.note(t("detections.file_binary"), "amber", "warning") : null),
    }) : null;
  return ui.panel(t("detections.artifacts"), [
    h("ul", { class: "list" }, entries.map(([path, sha], index) =>
      h("li", {}, h("div", { class: "grow" }, h("button", {
        class: "det-file mono wrap", type: "button", "aria-pressed": String(index === picked), dataset: { fkey: `file-${index}` },
        onclick: () => ctx.setQuery({ f: index === picked ? null : index }),
      }, icon("reports"), path)), h("span", { class: "faint mono", title: sha }, sha.slice(0, 8))))),
    viewer ? h("div", { class: "det-viewer" }, viewer) : null,
  ]);
}

function drawerFor(ctx, entry, data, close) {
  const { node, rule } = entry;
  const p = node ? node.props : null;
  const emulations = node ? data.emulations.filter((e) => e.props.candidate_id === node.id).sort((a, b) => String(a.created_at).localeCompare(String(b.created_at))) : [];
  const feedback = node ? data.feedback.filter((f) => f.props.candidate_id === node.id) : [];
  const history = p ? Object.entries(p.stage_history || {}) : [];
  const detail = () => api.get(`/api/operations/${ctx.op.id}/detections/${encodeURIComponent(entry.ref)}`, 15);
  const body = [
    h("div", { class: "row wrapping" }, ui.tag(tk("stage", stageOf(entry)), "blue"), h("span", { class: "chip mono" }, kindOf(entry)),
      p ? list(p.technique_ids).map((id) => ui.technique(id, ctx.op.name)) : null, node ? ui.classification(node.classification) : null),
    ui.kv([
      [t("detections.col.mission"), node && node.mission_id ? h("a", { href: ctx.hrefMission(node.mission_id) }, missionTitle(entry, data.titles) || short(node.mission_id)) : missionTitle(entry, data.titles) || null],
      [t("detections.finding"), node && p.finding_id ? h("a", { class: "mono", href: ctx.hrefMission(node.mission_id, { n: short(p.finding_id) }) }, short(p.finding_id)) : null],
      [t("detections.col.repo"), rule ? published(rule.published) : null],
      [t("detections.col.alerts"), rule ? alertsCell(rule.alerts) : null],
      [t("detections.col.tpfp"), rule ? h("span", { class: "mono" }, `${fmt.num(rule.true_positives)} / ${fmt.num(rule.false_positives)}${rule.fp_rate === null || rule.fp_rate === undefined ? "" : ` (${fmt.pct(rule.fp_rate)})`}`) : null],
      [t("detections.hours_candidate"), rule && rule.hours_hypothesis_to_candidate !== null ? h("span", { class: "mono" }, hours(rule.hours_hypothesis_to_candidate)) : null],
      [t("detections.hours_production"), rule && rule.hours_hypothesis_to_production !== null ? h("span", { class: "mono" }, hours(rule.hours_hypothesis_to_production)) : null],
      history.length ? [t("detections.stage_history"), h("span", { class: "row wrapping" }, history.map(([stage, at]) => h("span", { class: "chip" }, `${tk("stage", stage)} ${fmt.short(at)}`)))] : null,
      node ? [t("detections.created"), h("span", { class: "row wrapping" }, ui.actor(node.created_by), ui.time(node.created_at, "dt"))] : null,
      ["id", ui.ref(entry.ref, node ? node.id : entry.ref)],
    ]),
    !node ? ui.note(t("detections.no_node"), "amber", "warning") : null,
    !rule ? ui.note(t("detections.no_review"), "amber", "warning") : null,
    node ? ui.loader(detail, (d) => stagePanel(ctx, entry, d), { lines: 2, onError: (error) => ui.errorBox(error) }) : null,
    node ? validationSection(p.validation) : null,
    node ? backtestSection(ctx, p.backtest) : null,
    node ? emulationSection(ctx, emulations) : null,
    feedbackSection(feedback),
    node ? artifactsSection(ctx, p.artifact_refs) : null,
    node ? ui.loader(detail, (d) => [ruleSection(d), guideSection(d), notesSection(d)], { lines: 4, onError: () => h("span") }) : null,
  ];
  const emulate = ui.gated(ctx, "analyst", ui.button(t("detections.emu_request"), { glyph: "play", dataset: { fkey: "emulate-candidate" }, onclick: () => emulationDialog(ctx, entry, p.technique_ids) }));
  return ui.drawer({
    title: titleOf(entry), kicker: h("span", { class: "chip mono" }, entry.ref), classification: node ? node.classification : null, onClose: close, body,
    actions: node && node.mission_id ? [emulate, publishButton(ctx, entry, { kind: "primary", dataset: { fkey: "publish-candidate" } })] : null,
  });
}

// ---------------------------------------------------------------- screen

export function view(ctx) {
  const q = ctx.q;
  const base = `/api/operations/${ctx.op.id}`;
  const close = () => ctx.setQuery({ c: null, f: null });

  const body = ui.loader(
    () => Promise.all([
      api.get(`${base}/detections`, 120).catch((error) => ({ error })),
      api.get(`${base}/hunt-nodes?kind=detection_candidate&limit=500`),
      api.get(`${base}/hunt-nodes?kind=emulation_result&limit=500`),
      api.get(`${base}/hunt-nodes?kind=detection_feedback&limit=500`),
      api.get(`${base}/missions`),
    ]),
    ([reviewResult, candidates, emulations, feedback, missions]) => {
      const review = reviewResult.error ? null : reviewResult;
      const titles = Object.fromEntries(missions.map((m) => [m.id, m.title]));
      const entries = join(review, candidates);
      const data = { emulations, feedback, titles };
      const selected = q.c ? entries.find((e) => e.ref === q.c) : null;
      if (selected) ctx.drawer(drawerFor(ctx, selected, data, close));
      else if (q.c) ctx.drawer(ui.drawer({ title: t("state.not_found"), onClose: close, body: ui.note(t("detections.not_found"), "amber", "warning") }));

      if (!entries.length && !reviewResult.error) {
        return ui.empty(t("detections.empty_title"), t("detections.empty_text"), { icon: "detections", command: "ogar detection create" });
      }
      const needle = (q.q || "").toLowerCase();
      const rows = entries.filter((e) => !needle || [titleOf(e), missionTitle(e, titles), kindOf(e), stageOf(e), e.ref].some((v) => String(v).toLowerCase().includes(needle)));
      const columns = [
        { label: t("detections.col.stage"), cls: "fit", render: (e) => (stageOf(e) ? ui.tag(tk("stage", stageOf(e)), "blue") : h("span", { class: "faint" }, "–")), sort: (e) => STAGES.indexOf(stageOf(e)) },
        { label: t("detections.col.kind"), cls: "fit", render: (e) => h("span", { class: "chip mono" }, kindOf(e) || "–"), sort: kindOf },
        { label: t("detections.col.title"), render: (e) => h("span", { class: "clip", title: titleOf(e) }, titleOf(e)), sort: titleOf },
        { label: t("detections.col.mission"), cls: "fit opt cell-mission", render: (e) => h("span", { class: "clip muted", title: missionTitle(e, titles) }, missionTitle(e, titles) || "–"), sort: (e) => missionTitle(e, titles) },
        { label: t("detections.col.validated"), cls: "fit", render: (e) => (e.rule ? validated(e.rule.validated) : e.node && e.node.props.validation ? validated(e.node.props.validation.ok) : h("span", { class: "faint" }, "–")), sort: (e) => (e.rule ? Number(e.rule.validated) : null) },
        { label: t("detections.col.backtest"), cls: "fit opt", title: t("detections.col.backtest_help"), render: (e) => (e.rule ? h("span", { class: "mono" }, `${fmt.num(e.rule.backtest_hits)} · ${e.rule.backtest_fp_ratio === null || e.rule.backtest_fp_ratio === undefined ? "–" : fmt.pct(e.rule.backtest_fp_ratio)}`) : h("span", { class: "faint" }, "–")), sort: (e) => (e.rule ? e.rule.backtest_hits : null) },
        { label: t("detections.col.emulation"), cls: "fit", render: (e) => (e.rule ? ui.badge("emulation", e.rule.emulation) : h("span", { class: "faint" }, "–")), sort: (e) => (e.rule ? e.rule.emulation : null) },
        { label: t("detections.col.repo"), cls: "fit opt", render: (e) => (e.rule ? published(e.rule.published) : h("span", { class: "faint" }, "–")), sort: (e) => (e.rule ? e.rule.published : null) },
        { label: t("detections.col.alerts"), cls: "fit num opt", title: t("detections.col.alerts_help"), render: (e) => (e.rule ? alertsCell(e.rule.alerts) : h("span", { class: "faint" }, "–")), sort: (e) => (e.rule ? e.rule.alerts : null) },
        { label: t("detections.col.tpfp"), cls: "fit num opt", render: (e) => (e.rule ? h("span", { class: "mono" }, `${fmt.num(e.rule.true_positives)} / ${fmt.num(e.rule.false_positives)}`) : h("span", { class: "faint" }, "–")), sort: (e) => (e.rule ? e.rule.true_positives : null) },
        { label: t("detections.col.publish"), cls: "fit sticky-end", render: (e) => (e.node && e.node.mission_id ? publishButton(ctx, e, { class: "small" }) : h("span", { class: "faint" }, "–")) },
      ];
      return [
        indicatorsPanel(review, reviewResult.error),
        h("div", { style: { height: "12px" } }),
        h("div", { class: "toolbar" }, ui.search(q.q, (value) => ctx.setQuery({ q: value }), t("detections.filter"))),
        ui.table(columns, rows, {
          key: (e) => e.ref, selected: q.c, onOpen: (e) => ctx.setQuery({ c: e.ref, f: null }), label: t("nav.detections"),
          empty: ui.empty(t("state.no_match"), null, { compact: true, icon: "filter" }),
        }),
      ];
    }, { lines: 8 });

  return [ui.viewHead({ title: t("nav.detections"), sub: t("detections.sub"), classification: ctx.op.classification }), body];
}
