// Result of checking a source connection (POST /api/sources/probe, GET /api/sources/{name}/probe):
// reachable or why not, what the cluster is, which remote clusters it has, what the key can read.

import { h, icon } from "./dom.js";
import { fmt, t } from "./i18n.js";
import * as ui from "./ui.js";

const DATASETS_SHOWN = 10;

const chips = (items) => h("span", { class: "row wrapping", style: { gap: "4px" } }, items.map((item) => h("span", { class: "chip mono" }, item)));

function clusterLine(cluster) {
  return h("li", { class: "row wrapping" },
    icon("cluster"), h("span", { class: "mono" }, cluster.alias || "?"),
    cluster.connected ? ui.tag(t("env.connected"), "green", "check") : ui.blind(t("env.disconnected")),
    cluster.skip_unavailable === true ? h("span", { class: "chip mono", title: t("environment.skip_true") }, "skip_unavailable") : null);
}

/** Readable probe result. `result` is the API's ProbeResult. */
export function probeResult(result) {
  if (!result.ok) {
    return h("div", { class: "col probe", role: "status" },
      h("div", { class: "row" }, ui.tag(t("probe.failed"), "red", "cross")),
      ui.note([h("strong", {}, t("probe.error")), h("div", { class: "mono wrap", style: { "margin-top": "4px" } }, result.error || "?")], "red", "cross"),
      (result.notes || []).map((text) => ui.note(text, "amber", "warning")));
  }
  const datasets = Object.entries(result.datasets || {}).sort((a, b) => b[1] - a[1]);
  const clusters = result.remote_clusters || [];
  return h("div", { class: "col probe", role: "status" },
    h("div", { class: "row wrapping" }, ui.tag(t("probe.ok"), "green", "check"), result.backend ? h("span", { class: "chip" }, result.backend) : null),
    ui.kv([
      [t("probe.languages"), (result.languages || []).length ? chips(result.languages) : null],
      [t("probe.clusters"), clusters.length ? h("ul", { class: "list" }, clusters.map(clusterLine)) : h("span", { class: "muted" }, t("probe.no_clusters"))],
      [t("probe.datasets"), datasets.length
        ? h("div", { class: "col", style: { gap: "4px" } },
          h("span", { class: "muted" }, t("probe.datasets_count", { n: fmt.num(datasets.length) })),
          h("div", { class: "table-wrap" }, h("table", { class: "data" }, h("tbody", {}, datasets.slice(0, DATASETS_SHOWN).map(([name, docs]) =>
            h("tr", {}, h("td", { class: "mono" }, name), h("td", { class: "fit num mono" }, fmt.num(docs)))))),
          datasets.length > DATASETS_SHOWN ? h("span", { class: "faint" }, t("probe.datasets_more", { n: fmt.num(datasets.length - DATASETS_SHOWN) })) : null))
        : h("span", { class: "muted" }, t("probe.no_datasets"))],
      [t("probe.patterns"), (result.patterns || []).length ? chips(result.patterns) : null],
    ]),
    (result.notes || []).map((text) => ui.note(text, "amber", "warning")));
}
