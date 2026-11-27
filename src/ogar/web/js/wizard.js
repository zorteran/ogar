// Operations defined in the UI: the new-operation wizard, the one-click "quick operation" and the
// scope change of an existing operation. All of it ends in the two API calls the CLI path also
// ends in; the server builds the Scope and the guard enforces it.

import * as api from "./api.js";
import { clear, h, icon } from "./dom.js";
import { t, tk } from "./i18n.js";
import * as router from "./router.js";
import * as ui from "./ui.js";
import { actionsPicker, dataPicker, diffEmpty, diffNode, scopeDiff, scopeSources, windowPicker, windowText } from "./scope.js";

const STEPS = ["basics", "data", "time", "actions", "summary"];
const pad = (n) => String(n).padStart(2, "0");

/** The message of an API failure (a readable string even for validation errors). */
const problem = (error) => error.detail || error.message || String(error);

function failure(error) {
  return ui.errorBox(error);
}

// ---------------------------------------------------------------- new operation

export function newOperationDialog(ctx) {
  const body = h("div", { class: "col", style: { gap: "12px" } }, ui.spinner(t("state.loading")));
  const foot = h("div", { class: "row" });
  const dlg = ui.dialog({ title: t("wiz.title"), body, actions: foot, wide: true });
  Promise.all([api.get("/api/environments", 0), api.get("/api/sources", 0)]).then(
    ([envs, listing]) => start(envs, listing.action_kinds || []),
    (error) => { clear(body, failure(error)); clear(foot, ui.button(t("action.close"), { onclick: dlg.close })); });

  function start(envs, kinds) {
    if (!envs.length) {
      clear(body, ui.empty(t("wiz.no_envs"), t("wiz.no_envs_detail"), { icon: "environment", compact: true }));
      clear(foot, ui.button(t("action.close"), { onclick: dlg.close }));
      return;
    }
    const state = { step: 0, envName: envs[0].name };
    const name = h("input", { class: "input", maxlength: "200", required: true, autofocus: true, style: { width: "100%" }, placeholder: t("wiz.name_placeholder") });
    const team = h("input", { class: "input", maxlength: "200", style: { width: "100%" } });
    const envSelect = ui.select(envs.map((e) => ({ value: e.name, label: e.name })), state.envName, (value) => { state.envName = value; state.picker = null; });
    const win = windowPicker(null);
    const actions = actionsPicker(kinds, []);
    const slot = h("div");
    let busy = false;

    const env = () => envs.find((e) => e.name === state.envName);
    const picker = () => { if (!state.picker) state.picker = dataPicker(env().sources, {}); return state.picker; };

    const validate = () => {
      if (state.step === 0) {
        if (!name.value.trim()) return t("wiz.err_name");
      } else if (state.step === 1) {
        const issues = picker().problems();
        if (issues.length) return issues.join(" ");
      } else if (state.step === 2) {
        try { win.value(); } catch (error) { return error.message; }
      }
      return null;
    };

    const go = (delta) => {
      slot.replaceChildren();
      if (delta > 0) {
        const issue = validate();
        if (issue) return slot.append(ui.note(issue, "amber", "warning"));
      }
      state.step = Math.max(0, Math.min(STEPS.length - 1, state.step + delta));
      paint();
    };

    const create = async () => {
      if (busy) return;
      busy = true;
      slot.replaceChildren();
      paintFoot();
      try {
        const payload = { name: name.value.trim(), environment: state.envName, sources: picker().value(), window: win.value(), allowed_actions: actions.value() };
        if (team.value.trim()) payload.team = team.value.trim();
        const op = await api.post("/api/operations", payload);
        await ctx.reload();
        dlg.close();
        ctx.toast(t("wiz.created", { name: op.name }));
        router.go(["o", op.name]);
      } catch (error) {
        busy = false;
        slot.append(failure(error));
        paintFoot();
      }
    };

    const summary = () => {
      const sources = picker().value();
      const window = win.value();
      return ui.kv([
        [t("wiz.name"), h("span", { class: "mono" }, name.value.trim())],
        [t("wiz.team"), team.value.trim() || null],
        [t("scope.environment"), h("span", { class: "mono" }, state.envName)],
        [t("scope.patterns"), h("div", { class: "col", style: { gap: "4px" } }, Object.entries(sources).map(([source, patterns]) =>
          h("div", { class: "row wrapping" }, h("span", { class: "mono" }, source), env().primary === source ? ui.tag(t("scope.primary_tag"), "accent") : null, patterns.map((p) => h("span", { class: "chip mono" }, p)))))],
        [t("scope.window"), h("span", { class: "mono" }, windowText(window))],
        [t("scope.actions"), actions.value().length ? h("span", { class: "row wrapping" }, actions.value().map((a) => h("span", { class: "chip mono" }, a))) : h("span", { class: "muted" }, t("scope.read_only"))],
      ]);
    };

    const stepBody = () => {
      switch (STEPS[state.step]) {
        case "basics":
          return [
            ui.field(t("wiz.name"), name, t("wiz.name_help")),
            ui.field(t("wiz.team"), team, t("wiz.team_help")),
            envs.length > 1 ? ui.field(t("scope.environment"), envSelect, t("wiz.env_help")) : h("div", { class: "faint" }, t("wiz.env_only", { env: state.envName })),
          ];
        case "data":
          picker().load();
          return [h("p", { class: "muted" }, t("wiz.data_intro")), picker().node];
        case "time":
          return [h("p", { class: "muted" }, t("wiz.time_intro")), win.node];
        case "actions":
          return [h("p", { class: "muted" }, t("wiz.actions_intro")), actions.node];
        default:
          return [h("p", { class: "muted" }, t("wiz.summary_intro")), summary()];
      }
    };

    const paintFoot = () => {
      const last = state.step === STEPS.length - 1;
      clear(foot,
        ui.button(t("action.cancel"), { onclick: dlg.close }),
        h("span", { class: "spacer" }),
        state.step > 0 ? ui.button(t("wiz.back"), { onclick: () => go(-1), disabled: busy }) : null,
        last ? ui.button(t("wiz.create"), { kind: "primary", glyph: "plus", onclick: create, disabled: busy })
          : ui.button(t("wiz.next"), { kind: "primary", glyph: "arrowright", onclick: () => go(1) }));
    };

    const paint = () => {
      const stepper = h("div", { class: "steps", role: "list", "aria-label": t("wiz.title") }, STEPS.map((id, i) =>
        h("div", { class: ["step", i < state.step ? "done" : i === state.step ? "current" : ""], role: "listitem", "aria-current": i === state.step ? "step" : null }, `${i + 1}. ${tk("wiz.step", id)}`)));
      clear(body, stepper, h("h3", { class: "title" }, tk("wiz.step", STEPS[state.step])), stepBody(), slot);
      paintFoot();
      if (state.step === 0) name.focus();
    };
    paint();
  }
  return dlg;
}

// ---------------------------------------------------------------- quick operation

export function quickOperation(ctx) {
  let cancelled = false;
  const list = h("ul", { class: "list" });
  const slot = h("div");
  const foot = h("div", { class: "row" }, ui.button(t("action.cancel"), { onclick: () => dlg.close() }));
  const body = h("div", { class: "col", style: { gap: "12px" } }, h("p", { class: "muted" }, t("wiz.quick_intro")), list, slot);
  const dlg = ui.dialog({ title: t("wiz.quick"), body, actions: foot, wide: true, onClose: () => { cancelled = true; } });

  const mark = (state) => {
    if (state === "ok") return h("span", { class: "fg-green" }, icon("check"));
    if (state === "bad") return h("span", { class: "fg-red" }, icon("cross"));
    if (state === "warn") return h("span", { class: "fg-amber" }, icon("warning"));
    return h("i", { class: "spinner", "aria-hidden": "true" });
  };
  /** A progress line; set(state, text) replaces its mark and text in place. */
  const progress = (text) => {
    const icon_ = h("span", {}, mark("run"));
    const label = h("div", { class: "grow wrap" }, text);
    list.append(h("li", {}, icon_, label));
    return { set: (state, next) => { icon_.replaceChildren(mark(state)); if (next) label.textContent = next; } };
  };
  const finish = (error) => {
    if (error) slot.append(failure(error));
    clear(foot, ui.button(t("action.close"), { onclick: () => dlg.close() }));
  };

  (async () => {
    const envsLine = progress(t("wiz.quick_envs"));
    let envs;
    try {
      envs = await api.get("/api/environments", 0);
    } catch (error) {
      envsLine.set("bad");
      return finish(error);
    }
    if (!envs.length) { envsLine.set("bad", t("wiz.no_envs")); return finish(null); }
    const env = envs[0];
    envsLine.set("ok", t("wiz.quick_env", { env: env.name, n: env.sources.length }));
    const results = await Promise.all(env.sources.map(async (source) => {
      const probing = progress(t("wiz.quick_probe", { source: source.name }));
      try {
        const result = await api.get(`/api/sources/${encodeURIComponent(source.name)}/probe`, 0);
        if (!result.ok) throw new Error(result.error || "?");
        probing.set(result.patterns.length ? "ok" : "warn", t("wiz.quick_probed", { source: source.name, n: result.patterns.length }));
        return [source, result.patterns];
      } catch (error) {
        probing.set(source.primary ? "bad" : "warn", t("wiz.quick_probe_failed", { source: source.name, error: problem(error) }));
        return [source, null];
      }
    }));
    if (cancelled) return;
    const sources = {};
    for (const [source, patterns] of results) if (patterns && patterns.length) sources[source.name] = patterns;
    if (!sources[env.primary]) return finish(new Error(t("wiz.quick_no_primary", { source: env.primary })));
    const now = new Date();
    const name = `hunt-${now.getFullYear()}${pad(now.getMonth() + 1)}${pad(now.getDate())}-${pad(now.getHours())}${pad(now.getMinutes())}`;
    const creating = progress(t("wiz.quick_creating", { name }));
    try {
      const op = await api.post("/api/operations", { name, environment: env.name, sources, window: { days: 7 }, allowed_actions: [] });
      creating.set("ok", t("wiz.created", { name: op.name }));
      await ctx.reload();
      if (cancelled) return;
      dlg.close();
      ctx.toast(t("wiz.created", { name: op.name }));
      router.go(["o", op.name]);
    } catch (error) {
      creating.set("bad", t("wiz.quick_create_failed", { name }));
      finish(error);
    }
  })();
  return dlg;
}

// ---------------------------------------------------------------- scope change

export function scopeDialog(ctx) {
  const op = ctx.op;
  const body = h("div", { class: "col", style: { gap: "12px" } }, ui.spinner(t("state.loading")));
  const foot = h("div", { class: "row" });
  const dlg = ui.dialog({ title: t("scope.change_title", { name: op.name }), body, actions: foot, wide: true });
  Promise.all([api.get("/api/environments", 0), api.get("/api/sources", 0)]).then(
    ([envs, listing]) => start(envs.find((e) => e.name === op.environment), listing.action_kinds || []),
    (error) => { clear(body, failure(error)); clear(foot, ui.button(t("action.close"), { onclick: dlg.close })); });

  function start(env, kinds) {
    if (!env) {
      clear(body, ui.note(t("scope.change_no_env", { env: op.environment }), "red", "cross"));
      clear(foot, ui.button(t("action.close"), { onclick: dlg.close }));
      return;
    }
    const picker = dataPicker(env.sources, scopeSources(op.scope, env.primary));
    const win = windowPicker(op.scope);
    const actions = actionsPicker(kinds, op.scope.allowed_actions || []);
    const reason = h("textarea", { class: "textarea", rows: "2", maxlength: "500", required: true, style: { width: "100%" } });
    const slot = h("div");
    let phase = "edit";
    let busy = false;
    let chosen = null;

    const review = () => {
      slot.replaceChildren();
      const issues = picker.problems();
      if (issues.length) return slot.append(ui.note(issues.join(" "), "amber", "warning"));
      let window;
      try { window = win.value(); } catch (error) { return slot.append(ui.note(error.message, "amber", "warning")); }
      chosen = { sources: picker.value(), window, allowed_actions: actions.value() };
      phase = "review";
      paint();
    };

    const save = async () => {
      if (busy) return;
      slot.replaceChildren();
      const text = reason.value.trim();
      if (text.length < 3) return slot.append(ui.note(t("scope.err_reason"), "amber", "warning"));
      busy = true;
      paintFoot();
      try {
        await api.put(`/api/operations/${encodeURIComponent(op.id)}/scope`, { ...chosen, reason: text });
        await ctx.reload();
        dlg.close();
        ctx.toast(t("scope.changed"));
      } catch (error) {
        busy = false;
        slot.append(failure(error));
        paintFoot();
      }
    };

    const diff = () => scopeDiff(op.scope, env.primary, chosen.sources, chosen.window, chosen.allowed_actions);

    const paintFoot = () => {
      if (phase === "edit") {
        clear(foot, ui.button(t("action.cancel"), { onclick: dlg.close }), h("span", { class: "spacer" }), ui.button(t("scope.review"), { kind: "primary", glyph: "arrowright", onclick: review }));
      } else {
        clear(foot, ui.button(t("action.cancel"), { onclick: dlg.close }), h("span", { class: "spacer" }),
          ui.button(t("wiz.back"), { disabled: busy, onclick: () => { phase = "edit"; slot.replaceChildren(); paint(); } }),
          ui.button(t("scope.save"), { kind: "primary", disabled: busy || diffEmpty(diff()), onclick: save }));
      }
    };

    const paint = () => {
      if (phase === "edit") {
        picker.load();
        clear(body, h("p", { class: "muted" }, t("scope.change_intro")),
          h("h3", { class: "title" }, t("wiz.step.data")), picker.node,
          h("h3", { class: "title" }, t("wiz.step.time")), win.node,
          h("h3", { class: "title" }, t("wiz.step.actions")), actions.node, slot);
      } else {
        clear(body, h("h3", { class: "title" }, t("scope.diff_title")), diffNode(diff()),
          ui.field(t("scope.reason"), reason, t("scope.reason_help")), slot);
      }
      paintFoot();
      if (phase === "review") reason.focus();
    };
    paint();
  }
  return dlg;
}
