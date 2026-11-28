// Environment: what the environment can and cannot see. The screen answers one question:
// can a negative result be trusted here? Unknown or missing visibility is violet and never
// looks like "ok" (ADR-011, ADR-013).

import * as api from "../api.js";
import { h, icon } from "../dom.js";
import { fmt, t, tk, tn } from "../i18n.js";
import { discoveryButton, inventorySyncButton } from "../jobs.js";
import * as ui from "../ui.js";

const FIELDS_SHOWN = 60;
const MISSING_SHOWN = 12;
const RULES_SHOWN = 25;

const ofKind = (nodes, kind) => nodes.filter((n) => n.kind === kind);
const isUnknown = (value) => value === null || value === undefined || value === "" || value === "unknown";

/** Violet "unknown" marker: unknown never counts as "sees". */
function unknownMark() {
  const node = ui.blind(t("env.unknown"));
  node.title = t("env.unknown_title");
  return node;
}

function enumCell(prefix, value) {
  return isUnknown(value) ? unknownMark() : tk(prefix, value);
}

function plainCell(value) {
  return isUnknown(value) ? unknownMark() : h("span", {}, String(value));
}

function daysCell(value) {
  return isUnknown(value) ? unknownMark() : h("span", { class: "mono" }, t("environment.days", { n: fmt.num(value) }));
}

const yesNo = (value) => ui.badge("bool", String(Boolean(value)));

/** Source and cluster of a sensor or a cluster, "" for the local primary source. */
function whereLabel(props) {
  return [props.source, props.cluster].filter(Boolean).join("/") || t("env.local");
}

/** Key under which a data source counts documents per cluster ("(local)", "alias", "source/alias"). */
function clusterKey(props) {
  return props.source ? `${props.source}/${props.alias}` : props.alias;
}

function clusterLabel(key) {
  return key.replace("(local)", t("env.local"));
}

const mono = (text) => h("span", { class: "mono" }, text);
const chips = (items, attrs = {}) => h("span", { class: "row wrapping", style: { gap: "4px" } }, items.map((item) => h("span", { class: "chip mono", ...attrs }, item)));

// ---------------------------------------------------------------- trust strip

function trustStrip(nodes, summary, inventory) {
  const sensors = ofKind(nodes, "sensor");
  const blindSensors = sensors.filter((n) => ["direction", "tls_visibility", "tap_mode", "segment"].some((k) => isUnknown(n.props[k]))).length;
  const clusters = ofKind(nodes, "remote_cluster");
  const down = clusters.filter((n) => !n.props.connected).length;
  const missing = new Set(inventory.sources.flatMap((s) => s.missing));
  const incomplete = summary.ledger_incomplete || 0;
  const tone = (n) => (n > 0 ? "violet" : null);
  return h("div", { class: "stats" },
    ui.stat(t("environment.stat_sensors"), fmt.num(blindSensors), { tone: tone(blindSensors) }),
    ui.stat(t("environment.stat_clusters"), fmt.num(down), { tone: tone(down) }),
    ui.stat(t("environment.stat_incomplete"), fmt.num(incomplete), { tone: tone(incomplete) }),
    ui.stat(t("environment.stat_hosts"), inventory.inventory ? fmt.num(missing.size) : "–", { tone: inventory.inventory ? tone(missing.size) : "violet", title: inventory.inventory ? null : t("environment.no_inventory_short") }));
}

// ---------------------------------------------------------------- 1. sources and scope

function sourcesPanel(ctx, envs) {
  const env = envs.find((e) => e.name === ctx.op.environment);
  const scope = ctx.op.scope;
  const body = !env || !env.sources.length
    ? ui.empty(t("environment.no_sources"), t("environment.no_sources_detail"), { compact: true, icon: "database" })
    : ui.table([
      { label: t("scope.source"), cls: "fit", render: (s) => h("span", { class: "row" }, mono(s.name), s.primary ? ui.tag(t("scope.primary_tag"), "accent") : null) },
      { label: t("scope.backend"), cls: "fit", render: (s) => h("span", { class: "chip" }, s.kind) },
      { label: t("environment.arkime"), cls: "fit", title: t("scope.network_title"), render: (s) => h("span", { class: "row" }, yesNo(s.network), ...(s.network_clusters || []).map((c) => h("span", { class: "chip", title: t("environment.arkime_sensor_title") }, c))) },
      {
        label: t("scope.patterns"),
        render: (s) => {
          const list = (s.primary ? scope.index_patterns : (scope.sources || {})[s.name]) || [];
          return list.length ? chips(list) : h("span", { class: "muted" }, t("scope.out_of_scope"));
        },
      },
    ], env.sources, { label: t("environment.sources") });
  return ui.panel(t("environment.sources"), [
    env ? h("div", { class: "faint", style: { "margin-bottom": "8px" } }, t("environment.sources_note", { env: ctx.op.environment })) : null,
    body,
  ]);
}

// ---------------------------------------------------------------- 2. remote clusters

function clustersPanel(ctx, nodes, summary) {
  const clusters = ofKind(nodes, "remote_cluster");
  const sources = ofKind(nodes, "data_source");
  const incomplete = summary.ledger_incomplete || 0;
  const esql = (value) => {
    if (value === "ok") return ui.tag(t("environment.esql_ok"), "green", "check");
    if (value === "blocked") return h("span", { title: t("environment.esql_blocked_text") }, ui.tag(t("env.esql_blocked"), "amber", "blocked"));
    return h("span", { title: t("environment.esql_unknown_title") }, ui.blind(t("environment.esql_unknown")));
  };
  const table = ui.table([
    { label: t("env.cluster"), cls: "fit", sort: (n) => n.props.alias, render: (n) => h("span", { class: "row" }, icon("cluster"), mono(n.props.source ? `${n.props.source}/${n.props.alias}` : n.props.alias), n.props.mode ? h("span", { class: "chip", title: t("environment.mode") }, n.props.mode) : null) },
    { label: t("environment.state"), cls: "fit", render: (n) => (n.props.connected ? ui.tag(t("env.connected"), "green", "check") : ui.blind(t("env.disconnected"))) },
    {
      label: "skip_unavailable", cls: "fit", title: t("environment.skip_title"),
      render: (n) => (n.props.skip_unavailable === undefined || n.props.skip_unavailable === null ? h("span", { class: "faint" }, "–") : h("span", { class: "chip mono", title: n.props.skip_unavailable ? t("environment.skip_true") : t("environment.skip_false") }, String(n.props.skip_unavailable))),
    },
    { label: t("environment.esql"), cls: "fit", render: (n) => esql(n.props.esql) },
    {
      label: t("environment.seen_on_cluster"),
      render: (n) => {
        const key = clusterKey(n.props);
        const seen = sources.filter((s) => (s.props.clusters || {})[key]).sort((a, b) => a.props.dataset.localeCompare(b.props.dataset));
        if (!seen.length) return h("span", { class: "faint" }, t("environment.nothing_seen"));
        const docs = seen.reduce((sum, s) => sum + s.props.clusters[key], 0);
        return h("span", { class: "row wrapping", style: { gap: "4px" } },
          h("span", { class: "muted" }, t("environment.datasets_docs", { datasets: fmt.num(seen.length), docs: fmt.num(docs) })),
          seen.slice(0, 6).map((s) => h("span", { class: "chip mono", title: t("environment.docs_title", { n: fmt.num(s.props.clusters[key]) }) }, s.props.dataset)),
          seen.length > 6 ? h("span", { class: "faint" }, `+${seen.length - 6}`) : null);
      },
    },
  ], clusters, { label: t("env.clusters") });
  return ui.panel(t("env.clusters"), [
    incomplete > 0 ? ui.note([h("strong", {}, t("dash.incomplete", { n: fmt.num(incomplete) })), " ", t("environment.incomplete_text"), " ", h("a", { href: ctx.href("ledger", { incomplete: 1 }) }, t("action.show"))], "violet", "eyeoff") : null,
    clusters.length
      ? [
        h("div", { class: "faint", style: { margin: "8px 0" } }, t("environment.skip_note")),
        table,
        clusters.some((n) => n.props.esql === "blocked") ? h("div", { class: "faint", style: { "margin-top": "8px" } }, t("environment.esql_blocked_text")) : null,
      ]
      : ui.empty(t("environment.no_clusters"), t("environment.no_clusters_detail"), { compact: true, icon: "cluster" }),
  ]);
}

// ---------------------------------------------------------------- 3. sensors

function describeCommand(op) {
  return `ogar sensor set -o ${op} --name <sensor> --direction north-south|east-west|both --tls metadata|decrypted|none`;
}

function sensorsPanel(ctx, nodes) {
  const sensors = ofKind(nodes, "sensor");
  const blindDirection = sensors.filter((n) => isUnknown(n.props.direction)).length;
  const columns = [
    { label: t("env.sensor"), cls: "fit", sort: (n) => n.props.name, render: (n) => h("span", { class: "row" }, icon("sensor"), mono(n.props.name)) },
    { label: t("environment.kind"), cls: "fit", sort: (n) => n.props.sensor_kind, render: (n) => h("span", { class: "chip" }, tk("environment.sensor_kind", n.props.sensor_kind)) },
    { label: t("environment.where"), cls: "fit", sort: (n) => whereLabel(n.props), render: (n) => mono(whereLabel(n.props)) },
    { label: t("environment.segment"), cls: "fit", sort: (n) => n.props.segment || "", render: (n) => plainCell(n.props.segment) },
    { label: t("env.direction"), cls: "fit", sort: (n) => n.props.direction || "", render: (n) => enumCell("sensorval", n.props.direction) },
    { label: t("env.tls"), cls: "fit", sort: (n) => n.props.tls_visibility || "", render: (n) => enumCell("sensorval", n.props.tls_visibility) },
    { label: t("environment.tap"), cls: "fit", sort: (n) => n.props.tap_mode || "", render: (n) => enumCell("sensorval", n.props.tap_mode) },
    { label: t("environment.retention_meta"), cls: "fit num", sort: (n) => n.props.retention_meta_days, render: (n) => daysCell(n.props.retention_meta_days) },
    { label: t("environment.retention_pcap"), cls: "fit num", sort: (n) => n.props.retention_pcap_days, render: (n) => daysCell(n.props.retention_pcap_days) },
    { label: t("environment.community_id"), cls: "fit", render: (n) => yesNo(n.props.community_id) },
  ];
  return ui.panel(t("environment.sensors"), [
    blindDirection
      ? ui.note([h("strong", {}, t("dash.blind_sensors", { n: blindDirection })), " ", t("environment.describe_hint")], "violet", "eyeoff")
      : null,
    blindDirection ? h("div", { style: { margin: "8px 0" } }, ui.code(describeCommand(ctx.op.name), { label: t("environment.describe_cmd") })) : null,
    sensors.length
      ? h("div", { style: { "margin-top": "8px" } }, ui.table(columns, sensors, {
        key: (n) => n.ref, selected: ctx.q.s, onOpen: (n) => ctx.setQuery({ s: n.ref, d: null }), label: t("environment.sensors"),
      }))
      : ui.empty(t("environment.no_sensors"), t("environment.no_sensors_detail"), { compact: true, icon: "sensor", action: discoveryButton(ctx, { kind: "primary" }) }),
  ], sensors.length ? h("span", { class: "faint" }, t("environment.sensor_hint")) : null);
}

function sensorDrawer(ctx, nodes, edges, node, close) {
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const p = node.props;
  const datasets = edges.filter((e) => e.kind === "observed_on" && e.dst === node.id).map((e) => byId.get(e.src)).filter(Boolean).sort((a, b) => a.props.dataset.localeCompare(b.props.dataset));
  const unknownAttrs = ["segment", "direction", "tls_visibility", "tap_mode", "retention_meta_days", "retention_pcap_days"].filter((k) => isUnknown(p[k]));
  ctx.drawer(ui.drawer({
    title: p.name,
    kicker: [h("span", { class: "chip" }, tk("environment.sensor_kind", p.sensor_kind)), mono(whereLabel(p))],
    classification: node.classification,
    onClose: close,
    body: [
      unknownAttrs.length ? ui.note([h("strong", {}, t("environment.unknown_attrs", { n: unknownAttrs.length })), " ", t("env.unknown_title")], "violet", "eyeoff") : null,
      ui.kv([
        [t("env.sensor"), mono(p.name)],
        [t("environment.kind"), tk("environment.sensor_kind", p.sensor_kind)],
        [t("environment.where"), mono(whereLabel(p))],
        [t("environment.segment"), plainCell(p.segment)],
        [t("env.direction"), enumCell("sensorval", p.direction)],
        [t("env.tls"), enumCell("sensorval", p.tls_visibility)],
        [t("environment.tap"), enumCell("sensorval", p.tap_mode)],
        [t("environment.retention_meta"), daysCell(p.retention_meta_days)],
        [t("environment.retention_pcap"), daysCell(p.retention_pcap_days)],
        [t("environment.community_id"), yesNo(p.community_id)],
        [t("environment.described_by"), h("span", { class: "row" }, ui.actor(node.created_by), ui.time(node.created_at, "dt"))],
        [t("environment.node_ref"), ui.ref(node.ref, node.id)],
      ]),
      h("div", {},
        h("h3", { class: "title", style: { "margin-bottom": "6px" } }, t("environment.observed_datasets", { n: datasets.length })),
        datasets.length
          ? h("div", { class: "row wrapping", style: { gap: "4px" } }, datasets.map((d) => h("a", { class: "chip mono", href: ctx.hrefWith({ d: d.ref, s: null }), title: t("environment.open_dataset") }, d.props.dataset)))
          : h("div", { class: "muted" }, t("environment.no_observed"))),
      unknownAttrs.length ? h("div", {}, h("h3", { class: "title", style: { "margin-bottom": "6px" } }, t("environment.how_to_describe")), ui.code(describeCommand(ctx.op.name), { label: t("environment.describe_cmd") })) : null,
    ],
  }));
}

// ---------------------------------------------------------------- 4. host coverage

const MAX_INVENTORY_BYTES = 1_000_000; // the API refuses more (413)

/** Host inventory: read it from the configured directories, or import a file (one host per line,
 *  or CSV with a host / name column). Both replace the operation's own inventory; lead role. */
function inventoryControls(ctx) {
  const base = `/api/operations/${ctx.op.id}`;
  const slot = h("div", { "aria-live": "polite" });
  const picker = h("input", { type: "file", accept: ".txt,.csv,text/plain,text/csv", hidden: true, tabindex: "-1", "aria-label": t("environment.inventory_import") });
  const importButton = ui.gated(ctx, "lead", ui.button(t("environment.inventory_import"), { glyph: "download", title: t("environment.inventory_import_help"), onclick: () => picker.click() }));
  picker.addEventListener("change", async () => {
    const file = picker.files && picker.files[0];
    picker.value = "";
    if (!file) return;
    slot.replaceChildren();
    if (file.size > MAX_INVENTORY_BYTES) return slot.append(ui.note(t("environment.inventory_too_big"), "red", "cross"));
    importButton.disabled = true;
    try {
      const done = await api.postText(`${base}/inventory?name=${encodeURIComponent(file.name)}`, await file.text());
      ctx.toast(t("environment.inventory_imported", { n: fmt.num(done.hosts), source: done.source }));
      ctx.refresh(base);
    } catch (error) {
      slot.replaceChildren(ui.errorBox(error)); // 413 and 422 say why in their detail
    } finally {
      if (ctx.can("lead")) importButton.disabled = false;
    }
  });
  return h("div", { class: "col", style: { gap: "8px", "margin-top": "8px" } },
    h("div", { class: "row wrapping" }, inventorySyncButton(ctx), importButton, picker), slot);
}

function coveragePanel(ctx, inventory) {
  const inv = inventory.inventory;
  const sources = inventory.sources;
  const inherited = inventory.inventory_source;
  const head = inv
    ? h("div", { class: "row wrapping" }, icon("host"), h("strong", {}, tn("environment.inventory_hosts", inv.hosts)), h("span", { class: "muted" }, t("environment.inventory_from", { source: inv.source || "–" })), ui.time(inv.imported_at, "dt"), ui.classification(inventory.classification),
      inherited ? ui.tag(t("environment.inventory_inherited", { op: inherited.operation }), "blue", "arrowright") : null)
    : ui.note([h("strong", {}, t("environment.no_inventory")), " ", t("environment.no_inventory_text")], "violet", "eyeoff");
  const inheritedNote = inv && inherited
    ? ui.note(t("environment.inventory_inherited_note", { op: inherited.operation, when: fmt.dt(inherited.imported_at) }), "blue", "info") : null;
  const rows = sources.map((src) => {
    const missing = src.missing || [];
    const unknownInv = src.inventoried === null || src.inventoried === undefined;
    return h("div", { class: "env-cov" },
      h("div", { class: "row wrapping env-cov-head" },
        mono(src.dataset),
        h("span", { class: "muted" }, t("environment.reporting", { n: fmt.num(src.reporting) })),
        h("span", { class: "spacer" }),
        unknownInv
          ? ui.blind(t("env.inventory_unknown", { n: fmt.num(src.reporting) }))
          : [
            ui.meter(src.inventoried ? src.covered / src.inventoried : 0, missing.length ? "violet" : "green"),
            h("span", { class: "mono", title: t("environment.covered_title") }, `${fmt.num(src.covered)}/${fmt.num(src.inventoried)}`),
            missing.length ? ui.blind(t("env.missing_n", { n: fmt.num(missing.length) })) : ui.tag(t("env.full"), "green", "check"),
          ]),
      missing.length ? h("div", { class: "env-missing" },
        h("div", { class: "row wrapping", style: { gap: "4px" } }, missing.slice(0, MISSING_SHOWN).map((host) => h("span", { class: "chip mono" }, host))),
        missing.length > MISSING_SHOWN ? h("details", { class: "env-more" },
          h("summary", { class: "faint" }, t("environment.show_rest", { n: fmt.num(missing.length - MISSING_SHOWN) })),
          h("div", { class: "row wrapping", style: { gap: "4px", "margin-top": "4px" } }, missing.slice(MISSING_SHOWN).map((host) => h("span", { class: "chip mono" }, host)))) : null) : null);
  });
  return ui.panel(t("env.host_coverage"), [
    head,
    inheritedNote ? h("div", { style: { "margin-top": "8px" } }, inheritedNote) : null,
    inventoryControls(ctx),
    h("div", { class: "faint", style: { margin: "8px 0" } }, t("environment.coverage_note")),
    sources.length ? h("div", { class: "env-cov-list" }, rows) : h("div", { class: "muted" }, t("environment.no_endpoint")),
  ]);
}

// ---------------------------------------------------------------- 5. data sources

function dataSourcesPanel(ctx, nodes) {
  const all = ofKind(nodes, "data_source");
  const needle = (ctx.q.q || "").toLowerCase();
  const rows = needle
    ? all.filter((n) => [n.props.dataset, n.props.module, n.props.family, ...Object.keys(n.props.clusters || {}), ...(n.props.sources || [])].filter(Boolean).some((v) => String(v).toLowerCase().includes(needle)))
    : all;
  const total = all.reduce((sum, n) => sum + (n.props.doc_count || 0), 0);
  const columns = [
    { label: t("environment.dataset"), cls: "fit", sort: (n) => n.props.dataset, render: (n) => mono(n.props.dataset) },
    { label: t("environment.family"), cls: "fit", sort: (n) => n.props.family, render: (n) => h("span", { class: "chip" }, tk("environment.family_value", n.props.family)) },
    { label: t("environment.documents"), cls: "fit num", sort: (n) => n.props.doc_count, render: (n) => fmt.num(n.props.doc_count) },
    {
      label: t("environment.lives_in"),
      render: (n) => {
        const keys = Object.keys(n.props.clusters || {});
        return keys.length
          ? h("span", { class: "row", style: { gap: "4px", overflow: "hidden" } }, keys.map((k) => h("span", { class: "chip mono", title: t("environment.docs_title", { n: fmt.num(n.props.clusters[k]) }) }, clusterLabel(k))))
          : h("span", { class: "faint" }, "–");
      },
    },
    {
      label: t("environment.community_id"), cls: "fit num", title: t("environment.cid_title"),
      sort: (n) => n.props.community_id_ratio ?? null,
      render: (n) => (isUnknown(n.props.community_id_ratio) ? unknownMark() : h("span", { class: ["mono", n.props.community_id_ratio < 0.5 ? "muted" : ""] }, fmt.pct(n.props.community_id_ratio, 1))),
    },
    { label: t("environment.os"), cls: "fit", render: (n) => ((n.props.host_os_types || []).length ? chips(n.props.host_os_types) : h("span", { class: "faint" }, "–")) },
    {
      label: t("environment.reporting_hosts"), cls: "fit num", title: t("environment.reporting_hosts_title"),
      sort: (n) => (n.props.family === "endpoint" ? n.props.reporting_host_count || 0 : null),
      render: (n) => (n.props.family === "endpoint" ? fmt.num(n.props.reporting_host_count || 0) : h("span", { class: "faint" }, "–")),
    },
    { label: t("environment.fields"), cls: "fit num", sort: (n) => (n.props.fields || []).length, render: (n) => fmt.num((n.props.fields || []).length) },
  ];
  return ui.panel(t("environment.data_sources"), [
    h("div", { class: "toolbar" },
      ui.search(ctx.q.q, (value) => ctx.setQuery({ q: value }), t("environment.filter")),
      h("span", { class: "faint" }, t("environment.ds_summary", { n: fmt.num(all.length), docs: fmt.num(total) }))),
    all.length
      ? ui.table(columns, rows, {
        key: (n) => n.ref, selected: ctx.q.d, onOpen: (n) => ctx.setQuery({ d: n.ref, s: null }), label: t("environment.data_sources"),
        empty: ui.empty(t("state.no_match"), null, { compact: true, icon: "filter" }),
      })
      : ui.empty(t("environment.no_datasets"), t("environment.no_datasets_detail"), { compact: true, icon: "database", action: discoveryButton(ctx, { kind: "primary" }) }),
  ]);
}

function dataSourceDrawer(ctx, nodes, edges, node, close) {
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const p = node.props;
  const sensors = edges.filter((e) => e.kind === "observed_on" && e.src === node.id).map((e) => byId.get(e.dst)).filter(Boolean);
  const streams = edges.filter((e) => e.kind === "provides" && e.dst === node.id).map((e) => byId.get(e.src)).filter(Boolean);
  const fields = p.fields || [];
  const hosts = p.reporting_hosts || [];
  ctx.drawer(ui.drawer({
    title: p.dataset,
    kicker: [h("span", { class: "chip" }, tk("environment.family_value", p.family)), p.module ? h("span", { class: "chip mono" }, p.module) : null],
    classification: node.classification,
    onClose: close,
    body: [
      ui.kv([
        [t("environment.dataset"), mono(p.dataset)],
        [t("environment.module"), p.module ? mono(p.module) : null],
        [t("environment.documents"), fmt.num(p.doc_count)],
        [t("environment.community_id"), isUnknown(p.community_id_ratio) ? unknownMark() : h("span", { class: "row" }, yesNo(p.community_id), mono(fmt.pct(p.community_id_ratio, 1)))],
        [t("environment.os"), (p.host_os_types || []).length ? chips(p.host_os_types) : null],
        [t("environment.sources_col"), (p.sources || []).length ? chips(p.sources) : null],
        [t("environment.discovered_by"), h("span", { class: "row" }, ui.actor(node.created_by), ui.time(node.created_at, "dt"))],
        [t("environment.node_ref"), ui.ref(node.ref, node.id)],
      ]),
      h("div", {},
        h("h3", { class: "title", style: { "margin-bottom": "6px" } }, t("environment.lives_in")),
        Object.keys(p.clusters || {}).length
          ? h("ul", { class: "list" }, Object.entries(p.clusters).map(([key, docs]) => h("li", {}, mono(clusterLabel(key)), h("span", { class: "spacer" }), h("span", { class: "mono muted" }, t("environment.docs_title", { n: fmt.num(docs) })))))
          : h("div", { class: "muted" }, "–")),
      h("div", {},
        h("h3", { class: "title", style: { "margin-bottom": "6px" } }, t("environment.observed_on", { n: sensors.length })),
        sensors.length
          ? h("div", { class: "row wrapping", style: { gap: "4px" } }, sensors.map((s) => h("a", { class: "chip mono", href: ctx.hrefWith({ s: s.ref, d: null }), title: t("environment.open_sensor") }, icon("sensor"), `${s.props.name} · ${whereLabel(s.props)}`)))
          : h("div", { class: "muted" }, t("environment.no_sensor_for_dataset"))),
      h("div", {},
        h("h3", { class: "title", style: { "margin-bottom": "6px" } }, t("environment.streams", { n: streams.length })),
        streams.length
          ? h("div", { class: "row wrapping", style: { gap: "4px" } }, streams.map((s) => h("span", { class: "chip mono", title: tk("environment.stream_kind", s.props.stream_kind) }, [s.props.source, s.props.name].filter(Boolean).join(" / "))))
          : h("div", { class: "muted" }, "–")),
      p.family === "endpoint" ? h("div", {},
        h("h3", { class: "title", style: { "margin-bottom": "6px" } }, t("environment.reporting_hosts_n", { n: hosts.length })),
        hosts.length ? h("div", { class: "row wrapping", style: { gap: "4px" } }, hosts.map((host) => h("span", { class: "chip mono" }, host))) : h("div", { class: "muted" }, "–")) : null,
      h("div", {},
        h("h3", { class: "title", style: { "margin-bottom": "6px" } }, t("environment.fields_n", { n: fmt.num(fields.length) })),
        fields.length
          ? h("div", { class: "row wrapping", style: { gap: "4px" } }, fields.slice(0, FIELDS_SHOWN).map((f) => h("span", { class: "chip mono" }, f)), fields.length > FIELDS_SHOWN ? h("span", { class: "faint" }, t("environment.more", { n: fmt.num(fields.length - FIELDS_SHOWN) })) : null)
          : h("div", { class: "muted" }, "–")),
    ],
  }));
}

// ---------------------------------------------------------------- 6. terrain and existing rules

function terrainPanel(ctx, nodes) {
  const segments = ofKind(nodes, "network_segment");
  const terrain = ofKind(nodes, "key_terrain");
  const rules = ofKind(nodes, "existing_rule");
  if (!segments.length && !terrain.length && !rules.length) return null;
  const parts = [];
  if (segments.length) {
    parts.push(h("div", {}, h("h3", { class: "title", style: { "margin-bottom": "6px" } }, t("environment.segments")),
      ui.table([
        { label: t("environment.segment"), cls: "fit", render: (n) => h("span", { class: "row" }, icon("environment"), mono(n.props.name)) },
        { label: "CIDR", cls: "fit", render: (n) => ((n.props.cidrs || []).length ? chips(n.props.cidrs) : h("span", { class: "faint" }, "–")) },
        { label: t("environment.description"), render: (n) => h("span", { class: "clip", title: n.props.description || null }, n.props.description || "") },
      ], segments, { label: t("environment.segments") })));
  }
  if (terrain.length) {
    parts.push(h("div", {}, h("h3", { class: "title", style: { "margin-bottom": "6px" } }, t("environment.key_terrain")),
      ui.table([
        { label: t("environment.name"), cls: "fit", render: (n) => h("strong", {}, n.props.name) },
        { label: t("environment.criticality"), cls: "fit", sort: (n) => ["critical", "high", "medium", "low"].indexOf(n.props.criticality), render: (n) => h("span", { class: "chip" }, tk("environment.criticality_value", n.props.criticality)) },
        { label: t("environment.hosts"), render: (n) => ((n.props.hosts || []).length || (n.props.ips || []).length ? chips([...(n.props.hosts || []), ...(n.props.ips || [])]) : h("span", { class: "faint" }, "–")) },
        { label: t("environment.segment"), cls: "fit", render: (n) => (n.props.segment ? mono(n.props.segment) : h("span", { class: "faint" }, "–")) },
        { label: t("environment.owner"), cls: "fit", render: (n) => n.props.owner || h("span", { class: "faint" }, "–") },
        { label: t("environment.note"), render: (n) => h("span", { class: "clip", title: n.props.note || null }, n.props.note || "") },
      ], terrain, { label: t("environment.key_terrain") })));
  }
  if (rules.length) {
    const shown = rules.slice(0, RULES_SHOWN);
    parts.push(h("div", {}, h("h3", { class: "title", style: { "margin-bottom": "6px" } }, t("environment.rules", { n: fmt.num(rules.length) })),
      ui.table([
        { label: t("environment.name"), sort: (n) => n.props.name, render: (n) => h("span", { class: "clip", title: n.props.name }, n.props.name) },
        { label: t("environment.enabled"), cls: "fit", render: (n) => yesNo(n.props.enabled) },
        { label: t("environment.rule_type"), cls: "fit", render: (n) => h("span", { class: "chip mono" }, [n.props.rule_type, n.props.language].filter(Boolean).join(" / ") || "–") },
        { label: t("environment.techniques"), cls: "fit", render: (n) => ((n.props.technique_ids || []).length ? h("span", { class: "row", style: { gap: "4px" } }, n.props.technique_ids.slice(0, 4).map((id) => ui.technique(id, ctx.op.name)), n.props.technique_ids.length > 4 ? h("span", { class: "faint" }, `+${n.props.technique_ids.length - 4}`) : null) : h("span", { class: "faint" }, "–")) },
      ], shown, { label: t("environment.rules", { n: fmt.num(rules.length) }) }),
      rules.length > RULES_SHOWN ? h("div", { class: "faint", style: { "margin-top": "6px" } }, t("environment.rules_more", { n: fmt.num(rules.length - RULES_SHOWN) })) : null));
  }
  return ui.panel(t("environment.terrain"), h("div", { class: "col", style: { gap: "16px" } }, parts));
}

// ---------------------------------------------------------------- view

export function view(ctx) {
  const base = `/api/operations/${ctx.op.id}`;
  const q = ctx.q;
  const close = () => ctx.setQuery({ s: null, d: null });

  const body = ui.loader(
    () => Promise.all([api.get("/api/environments", 300), api.get(`${base}/environment`, 30), api.get(`${base}/inventory`, 30), api.get(`${base}/summary`, 30)]),
    ([envs, env, inventory, summary]) => {
      const { nodes, edges } = env;
      const discovered = nodes.some((n) => ["sensor", "remote_cluster", "data_source"].includes(n.kind));

      if (q.s) {
        const node = nodes.find((n) => n.kind === "sensor" && (n.ref === q.s || n.id === q.s));
        if (node) sensorDrawer(ctx, nodes, edges, node, close);
        else ctx.drawer(ui.drawer({ title: t("state.not_found"), onClose: close, body: ui.note(t("environment.sensor_missing"), "amber", "warning") }));
      } else if (q.d) {
        const node = nodes.find((n) => n.kind === "data_source" && (n.ref === q.d || n.id === q.d));
        if (node) dataSourceDrawer(ctx, nodes, edges, node, close);
        else ctx.drawer(ui.drawer({ title: t("state.not_found"), onClose: close, body: ui.note(t("environment.dataset_missing"), "amber", "warning") }));
      }

      if (!discovered) {
        return [
          sourcesPanel(ctx, envs),
          ui.empty(t("env.no_discovery"), t("environment.no_discovery_detail"), { icon: "environment", action: discoveryButton(ctx, { kind: "primary" }) }),
          h("div", { style: { "margin-top": "16px" } }, coveragePanel(ctx, inventory)),
        ];
      }
      return [
        trustStrip(nodes, summary, inventory),
        h("div", { class: "col", style: { gap: "16px", "margin-top": "16px" } },
          sourcesPanel(ctx, envs),
          clustersPanel(ctx, nodes, summary),
          sensorsPanel(ctx, nodes),
          coveragePanel(ctx, inventory),
          dataSourcesPanel(ctx, nodes),
          terrainPanel(ctx, nodes),
          h("div", { class: "faint", style: { "text-align": "right" } }, t("environment.field_count", { n: fmt.num(env.field_count) }))),
      ];
    },
    { lines: 10 },
  );

  return [
    ui.viewHead({
      title: t("nav.environment"), sub: t("environment.sub"), classification: ctx.op.classification,
      kicker: [h("span", { class: "chip" }, icon("environment"), ctx.op.environment)],
      actions: discoveryButton(ctx),
    }),
    body,
  ];
}
