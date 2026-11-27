// Sources: where OGAR reads from (ADR-020). They belong to the instance, not to an operation.
// Sources from the configuration file are shown read-only; the ones defined here can be added,
// changed (address, key rotation, certificate), switched off and checked. A key is never shown or
// fetched: the form only says whether one is stored and an empty field keeps it.

import * as api from "../api.js";
import { clear, h, icon } from "../dom.js";
import { t, tn } from "../i18n.js";
import { probeResult } from "../probe.js";
import * as ui from "../ui.js";

const NAME_RE = /^[a-z][a-z0-9_-]{0,31}$/;

const mono = (text) => h("span", { class: "mono wrap" }, text);
const stored = (yes, label) => (yes ? ui.tag(label, "green", "check") : ui.tag(t("src.none"), "grey", "blocked"));

/** The body of PUT /api/sources/{name} that changes nothing but `patch` (secrets are kept). */
function bodyOf(view, patch = {}) {
  return {
    environment: view.environment, is_primary: view.is_primary, kind: view.kind, url: view.url, verify_tls: view.verify_tls,
    ca_pem: null, api_key: null, kibana_url: view.kibana_url, kibana_space: view.kibana_space, remote_query: view.remote_query,
    arkime: view.arkime ? { url: view.arkime.url, auth: view.arkime.auth, username: view.arkime.username || null, password: null } : null,
    enabled: view.enabled, ...patch,
  };
}

/** Warnings returned by a save (e.g. certificate verification off). */
function showNotes(notes, title) {
  const dlg = ui.dialog({
    title, wide: true,
    body: [ui.note(t("src.saved_notes"), "", "info"), ...notes.map((text) => ui.note(text, "amber", "warning"))],
    actions: ui.button(t("action.close"), { kind: "primary", onclick: () => dlg.close() }),
  });
}

// ---------------------------------------------------------------- the form

function sourceForm(ctx, existing, environments) {
  const edit = Boolean(existing);
  const name = h("input", { class: "input mono", value: existing ? existing.name : "", disabled: edit, maxlength: "32", placeholder: "elastic-prod", autofocus: !edit, autocomplete: "off", spellcheck: "false", style: { width: "100%" } });
  const env = h("input", { class: "input mono", value: existing ? existing.environment : (environments[0] || "default"), maxlength: "64", list: "src-envs", autocomplete: "off", spellcheck: "false", style: { width: "100%" } });
  const envList = h("datalist", { id: "src-envs" }, environments.map((e) => h("option", { value: e })));
  const primary = h("input", { type: "checkbox", checked: existing ? existing.is_primary : false });
  const kind = ui.select([{ value: "elastic", label: "elastic" }, { value: "opensearch", label: "opensearch" }], existing ? existing.kind : "elastic", () => {});
  const url = h("input", { class: "input mono", value: existing ? existing.url : "", placeholder: "https://host:9200", autocomplete: "off", spellcheck: "false", autofocus: edit, style: { width: "100%" } });
  const verify = h("input", { type: "checkbox", checked: existing ? existing.verify_tls : true });
  const ca = h("textarea", { class: "textarea mono", rows: "4", spellcheck: "false", placeholder: "-----BEGIN CERTIFICATE-----", style: { width: "100%" } });
  const key = h("input", { class: "input mono", type: "password", autocomplete: "new-password", spellcheck: "false", style: { width: "100%" } });
  const kibana = h("input", { class: "input mono", value: existing ? existing.kibana_url || "" : "", placeholder: "https://host:5601", autocomplete: "off", spellcheck: "false", style: { width: "100%" } });
  const space = h("input", { class: "input mono", value: existing ? existing.kibana_space : "default", style: { width: "100%" } });
  const remote = ui.select([{ value: "auto", label: "auto" }, { value: "esql", label: "esql" }, { value: "search", label: "search" }], existing ? existing.remote_query : "auto", () => {});
  const arkimeOn = h("input", { type: "checkbox", checked: Boolean(existing && existing.arkime) });
  const arkUrl = h("input", { class: "input mono", value: existing && existing.arkime ? existing.arkime.url : "", placeholder: "https://host:8005", autocomplete: "off", spellcheck: "false", style: { width: "100%" } });
  const arkAuth = ui.select([{ value: "digest", label: "digest" }, { value: "basic", label: "basic" }, { value: "none", label: "none" }], existing && existing.arkime ? existing.arkime.auth : "digest", () => {});
  const arkUser = h("input", { class: "input mono", value: existing && existing.arkime ? existing.arkime.username || "" : "", autocomplete: "off", style: { width: "100%" } });
  const arkPass = h("input", { class: "input mono", type: "password", autocomplete: "new-password", style: { width: "100%" } });
  const enabled = h("input", { type: "checkbox", checked: existing ? existing.enabled : true });
  const arkimeBox = h("div", { class: "form-grid span-all", hidden: !arkimeOn.checked },
    ui.field(t("src.arkime_url"), arkUrl), ui.field(t("src.arkime_auth"), arkAuth),
    ui.field(t("src.arkime_user"), arkUser), ui.field(t("src.arkime_password"), arkPass, edit && existing.arkime ? t("src.keep_secret") : null));
  arkimeOn.addEventListener("change", () => { arkimeBox.hidden = !arkimeOn.checked; });

  const slot = h("div", { class: "col" });
  const probeSlot = h("div");
  let probeBusy = false;
  let lastProbe = null; // {sig, ok, error}
  let armed = false;
  let saveBtn = null;
  let probeBtn = null;

  const body = () => ({
    environment: env.value.trim() || "default",
    is_primary: primary.checked,
    kind: kind.value,
    url: url.value.trim(),
    verify_tls: verify.checked,
    ca_pem: ca.value.trim() || null,
    api_key: key.value.trim() || null,
    kibana_url: kibana.value.trim() || null,
    kibana_space: space.value.trim() || "default",
    remote_query: remote.value,
    arkime: arkimeOn.checked ? { url: arkUrl.value.trim(), auth: arkAuth.value, username: arkUser.value.trim() || null, password: arkPass.value || null } : null,
    enabled: enabled.checked,
  });

  const disarm = () => {
    if (!armed) return;
    armed = false;
    slot.replaceChildren();
    if (saveBtn) saveBtn.lastChild.textContent = t("action.save");
  };

  const probe = async () => {
    if (probeBusy) return;
    if (!url.value.trim()) return clear(probeSlot, ui.note(t("src.err_url"), "amber", "warning"));
    probeBusy = true;
    probeBtn.disabled = true;
    const payload = body();
    clear(probeSlot, ui.spinner(t("src.probing")));
    try {
      const result = await api.post("/api/sources/probe", edit ? { ...payload, name: existing.name } : payload);
      lastProbe = { sig: JSON.stringify(payload), ok: result.ok, error: result.error };
      clear(probeSlot, probeResult(result));
    } catch (error) {
      lastProbe = { sig: JSON.stringify(payload), ok: false, error: error.detail || error.message };
      clear(probeSlot, ui.errorBox(error));
    } finally {
      probeBusy = false;
      probeBtn.disabled = false;
    }
  };

  const save = async () => {
    slot.replaceChildren();
    if (!edit && !NAME_RE.test(name.value.trim())) return slot.append(ui.note(t("src.err_name"), "amber", "warning"));
    if (!url.value.trim()) return slot.append(ui.note(t("src.err_url"), "amber", "warning"));
    const payload = body();
    if (!armed && lastProbe && !lastProbe.ok && lastProbe.sig === JSON.stringify(payload)) {
      armed = true;
      saveBtn.lastChild.textContent = t("src.save_anyway");
      return slot.append(ui.note([h("strong", {}, t("src.probe_failed_confirm")), h("div", { class: "mono wrap", style: { "margin-top": "4px" } }, lastProbe.error || "?")], "amber", "warning"));
    }
    saveBtn.disabled = true;
    try {
      const target = `/api/sources/${encodeURIComponent(edit ? existing.name : name.value.trim())}`;
      const result = edit ? await api.put(target, payload) : await api.post(target, payload);
      dlg.close();
      ctx.refresh();
      ctx.toast(t("src.saved", { name: result.source.name }));
      if ((result.notes || []).length) showNotes(result.notes, t("src.notes_title", { name: result.source.name }));
    } catch (error) {
      saveBtn.disabled = false;
      slot.append(ui.errorBox(error));
    }
  };

  saveBtn = ui.button(t("action.save"), { kind: "primary", onclick: save });
  probeBtn = ui.button(t("src.probe"), { glyph: "sensor", onclick: probe });
  const form = h("form", { class: "col", novalidate: true, autocomplete: "off", onsubmit: (event) => { event.preventDefault(); save(); }, oninput: disarm, onchange: disarm },
    envList,
    h("div", { class: "form-grid" },
      ui.field(t("src.name"), name, edit ? t("src.name_fixed") : t("src.name_help")),
      ui.field(t("src.environment"), env, t("src.environment_help")),
      ui.field(t("src.kind"), kind),
      h("div", { class: "field" }, h("span", { class: "label" }, t("src.flags")),
        h("label", { class: "check" }, primary, t("src.primary")), h("span", { class: "help" }, t("src.primary_help")),
        h("label", { class: "check" }, enabled, t("src.enabled"))),
      h("div", { class: "span-all" }, ui.field(t("src.url"), url, t("src.url_help"))),
      h("div", { class: "span-all" }, ui.field(t("src.api_key"), key, edit ? (existing.has_api_key ? t("src.key_keep") : t("src.key_none_stored")) : t("src.key_new_help"))),
      h("div", { class: "field" }, h("span", { class: "label" }, t("src.tls")), h("label", { class: "check" }, verify, t("src.verify_tls")), h("span", { class: "help" }, t("src.verify_help"))),
      ui.field(t("src.ca"), ca, edit ? (existing.has_ca ? t("src.ca_keep") : t("src.ca_help")) : t("src.ca_help")),
      ui.field(t("src.kibana_url"), kibana, t("src.kibana_help")), ui.field(t("src.kibana_space"), space),
      ui.field(t("src.remote_query"), remote, t("src.remote_query_help")),
      h("div", { class: "field span-all" }, h("label", { class: "check" }, arkimeOn, t("src.arkime"))), arkimeBox),
    h("div", { class: "row wrapping" }, probeBtn, h("span", { class: "faint" }, t("src.probe_help")),
      edit && existing.has_ca ? h("span", { class: "faint" }, t("src.probe_ca_hint")) : null),
    probeSlot, slot);
  const dlg = ui.dialog({
    title: edit ? t("src.edit_title", { name: existing.name }) : t("src.add_title"), body: form, wide: true,
    actions: [ui.button(t("action.cancel"), { onclick: () => dlg.close() }), saveBtn],
  });
  return dlg;
}

// ---------------------------------------------------------------- one source

function sourceCard(ctx, s, environments) {
  const slot = h("div");
  const check = async () => {
    clear(slot, ui.spinner(t("src.probing")));
    try {
      clear(slot, probeResult(await api.get(`/api/sources/${encodeURIComponent(s.name)}/probe`, 0)),
        h("div", {}, ui.button(t("src.hide_probe"), { class: "small", onclick: () => slot.replaceChildren() })));
    } catch (error) {
      clear(slot, ui.errorBox(error, check));
    }
  };
  const toggle = async () => {
    if (s.enabled) {
      const yes = await ui.confirm({ title: t("src.disable_title", { name: s.name }), body: ui.note(t("src.disable_text"), "amber", "warning"), confirmLabel: t("src.disable") });
      if (!yes) return;
    }
    try {
      const result = await api.put(`/api/sources/${encodeURIComponent(s.name)}`, bodyOf(s, { enabled: !s.enabled }));
      ctx.toast(s.enabled ? t("src.disabled", { name: s.name }) : t("src.enabled_done", { name: s.name }));
      if ((result.notes || []).length) showNotes(result.notes, t("src.notes_title", { name: s.name }));
    } catch (error) {
      ctx.toast(error.detail || error.message, "error");
    }
    ctx.refresh();
  };
  const fromFile = s.origin === "file";
  return h("section", { class: ["panel", "source", s.enabled ? "" : "off"], dataset: { source: s.name } },
    h("div", { class: "row wrapping" },
      icon("database"), h("h3", { class: "mono" }, s.name),
      s.is_primary ? ui.tag(t("scope.primary_tag"), "accent") : null,
      h("span", { class: "chip" }, s.kind),
      ui.tag(fromFile ? t("src.origin_file") : t("src.origin_stored"), fromFile ? "grey" : "blue", fromFile ? "lock" : "user"),
      s.enabled ? ui.tag(t("src.on"), "green", "check") : ui.tag(t("src.off"), "grey", "blocked"),
      h("span", { class: "spacer" }),
      ui.gated(ctx, "lead", ui.button(t("src.probe"), { glyph: "sensor", onclick: check })),
      fromFile ? null : [
        ui.gated(ctx, "admin", ui.button(t("src.edit"), { glyph: "field", onclick: () => sourceForm(ctx, s, environments) })),
        ui.gated(ctx, "admin", ui.button(s.enabled ? t("src.disable") : t("src.enable"), { onclick: toggle })),
      ]),
    ui.kv([
      [t("src.url"), mono(s.url)],
      [t("src.tls"), s.verify_tls ? ui.tag(t("src.tls_verified"), "green", "check") : ui.tag(t("src.tls_off"), "amber", "warning")],
      [t("src.api_key"), stored(s.has_api_key, t("src.stored"))],
      [t("src.ca"), stored(s.has_ca, t("src.stored"))],
      [t("src.remote_query"), mono(s.remote_query)],
      [t("src.kibana"), s.kibana_url ? h("span", { class: "row wrapping" }, mono(s.kibana_url), h("span", { class: "chip mono", title: t("src.kibana_space") }, s.kibana_space)) : null],
      [t("src.arkime"), s.arkime ? h("span", { class: "row wrapping" }, mono(s.arkime.url), h("span", { class: "chip mono" }, s.arkime.auth), s.arkime.username ? h("span", { class: "chip mono" }, s.arkime.username) : null) : null],
      [t("src.version"), fromFile ? null : h("span", { class: "row wrapping" }, h("span", { class: "chip mono" }, `v${s.version}`), ui.actor(s.updated_by), ui.time(s.updated_at, "dt"))],
    ]),
    fromFile ? ui.note(t("src.file_hint"), "", "lock") : null,
    slot);
}

// ---------------------------------------------------------------- the screen

function groups(list) {
  const byEnv = new Map();
  for (const s of list) {
    if (!byEnv.has(s.environment)) byEnv.set(s.environment, []);
    byEnv.get(s.environment).push(s);
  }
  return [...byEnv].sort((a, b) => a[0].localeCompare(b[0]));
}

export function view(ctx) {
  const add = (environments) => sourceForm(ctx, null, environments);
  return [
    ui.viewHead({ title: t("src.title"), sub: t("src.sub") }),
    ui.loader(() => api.get("/api/sources", 0), (data) => {
      const environments = [...new Set(data.sources.map((s) => s.environment))].sort();
      const top = h("div", { class: "toolbar" }, ui.gated(ctx, "admin", ui.button(t("src.add"), { kind: "primary", glyph: "plus", onclick: () => add(environments) })),
        h("span", { class: "faint" }, t("src.count", { n: data.sources.length, envs: environments.length })),
        ctx.can("admin") ? null : h("span", { class: "faint" }, t("src.admin_only")));
      if (!data.sources.length) {
        return [top, ui.empty(t("src.empty"), t("src.empty_detail"), { icon: "database", compact: true })];
      }
      return [top, h("div", { class: "col", style: { gap: "20px" } }, groups(data.sources).map(([environment, list]) =>
        h("section", { class: "section" },
          h("div", { class: "section-head" }, icon("environment"), h("h2", { class: "mono" }, environment), h("span", { class: "faint" }, tn("n.sources", list.length))),
          h("div", { class: "col" }, list.map((s) => sourceCard(ctx, s, environments))))))];
    }, { lines: 6 }),
  ];
}
