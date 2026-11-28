// Result of checking a source connection (POST /api/sources/probe, GET /api/sources/{name}/probe):
// reachable or why not, what the cluster is, which remote clusters it has, what the key can read.

import { clear, h, icon } from "./dom.js";
import { fmt, has, t } from "./i18n.js";
import * as ui from "./ui.js";

const DATASETS_SHOWN = 10;

const chips = (items) => h("span", { class: "row wrapping", style: { gap: "4px" } }, items.map((item) => h("span", { class: "chip mono" }, item)));

/** Warnings of a probe as text: the translation of each ``code`` when the UI has one, else the
 *  API's English ``text``. Older servers send only ``notes``. */
export function probeNotes(result) {
  if (Array.isArray(result.warnings) && result.warnings.length) {
    // the English text carries the backend's own error for a failed alert-index lookup: keep it
    return result.warnings.map((w) => (has(`probe.warn.${w.code}`) ? t(`probe.warn.${w.code}`) + (w.code === "alert_discovery_failed" ? ` (${w.text})` : "") : w.text));
  }
  return result.notes || [];
}

function clusterLine(cluster) {
  return h("li", { class: "row wrapping" },
    icon("cluster"), h("span", { class: "mono" }, cluster.alias || "?"),
    cluster.connected ? ui.tag(t("env.connected"), "green", "check") : ui.blind(t("env.disconnected")),
    cluster.skip_unavailable === true ? h("span", { class: "chip mono", title: t("environment.skip_true") }, "skip_unavailable") : null);
}

/** Dataset table of a probe: the first rows, the rest behind "+N more". */
function datasetsTable(datasets) {
  const box = h("div", { class: "col", style: { gap: "4px" } });
  let all = false;
  const paint = () => {
    const shown = all ? datasets : datasets.slice(0, DATASETS_SHOWN);
    clear(box,
      h("span", { class: "muted" }, t("probe.datasets_count", { n: fmt.num(datasets.length) })),
      h("div", { class: "table-wrap" }, h("table", { class: "data" }, h("tbody", {}, shown.map(([name, docs]) =>
        h("tr", {}, h("td", { class: "mono" }, name), h("td", { class: "fit num mono" }, fmt.num(docs))))))),
      datasets.length > DATASETS_SHOWN
        ? h("button", { class: "linklike", type: "button", "aria-expanded": String(all), onclick: () => { all = !all; paint(); } },
          all ? t("wiz.datasets_less") : t("probe.datasets_more", { n: fmt.num(datasets.length - DATASETS_SHOWN) }))
        : null);
  };
  paint();
  return box;
}

/** Readable probe result. `result` is the API's ProbeResult. */
export function probeResult(result) {
  if (!result.ok) {
    return h("div", { class: "col probe", role: "status" },
      h("div", { class: "row" }, ui.tag(t("probe.failed"), "red", "cross")),
      ui.note([h("strong", {}, t("probe.error")), h("div", { class: "mono wrap", style: { "margin-top": "4px" } }, result.error || "?")], "red", "cross"),
      probeNotes(result).map((text) => ui.note(text, "amber", "warning")));
  }
  const datasets = Object.entries(result.datasets || {}).sort((a, b) => b[1] - a[1]);
  const clusters = result.remote_clusters || [];
  const alerts = result.alert_patterns || [];
  return h("div", { class: "col probe", role: "status" },
    h("div", { class: "row wrapping" }, ui.tag(t("probe.ok"), "green", "check"), result.backend ? h("span", { class: "chip" }, result.backend) : null),
    ui.kv([
      [t("probe.languages"), (result.languages || []).length ? chips(result.languages) : null],
      [t("probe.clusters"), clusters.length ? h("ul", { class: "list" }, clusters.map(clusterLine)) : h("span", { class: "muted" }, t("probe.no_clusters"))],
      [t("probe.datasets"), datasets.length ? datasetsTable(datasets) : h("span", { class: "muted" }, t("probe.no_datasets"))],
      [t("probe.patterns"), (result.patterns || []).length ? chips(result.patterns) : null],
      [t("probe.alert_patterns"), alerts.length ? chips(alerts.map((a) => (a.doc_count === null || a.doc_count === undefined ? a.pattern : `${a.pattern} · ${fmt.compact(a.doc_count)}`))) : null],
    ]),
    probeNotes(result).map((text) => ui.note(text, "amber", "warning")));
}
