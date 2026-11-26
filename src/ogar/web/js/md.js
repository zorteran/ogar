// Markdown to DOM nodes for reports. Builds elements, never markup; only http(s) links pass.

import { h } from "./dom.js";
import { safeUrl } from "./ui.js";

function inline(text) {
  const out = [];
  const pattern = /(\*\*([^*]+)\*\*|`([^`]+)`|(?<![\w*])\*([^*\s][^*]*)\*(?![\w*])|(?<![\w_])_([^_\s][^_]*)_(?![\w_])|\[([^\]]+)\]\(([^)\s]+)\))/g;
  let last = 0;
  let m;
  while ((m = pattern.exec(text))) {
    if (m.index > last) out.push(text.slice(last, m.index));
    if (m[2]) out.push(h("strong", {}, inline(m[2])));
    else if (m[3]) out.push(h("code", {}, m[3]));
    else if (m[4] || m[5]) out.push(h("em", {}, m[4] || m[5]));
    else if (safeUrl(m[7])) out.push(h("a", { href: m[7], target: "_blank", rel: "noopener noreferrer" }, m[6]));
    else out.push(m[6]);
    last = pattern.lastIndex;
  }
  if (last < text.length) out.push(text.slice(last));
  return out;
}

function cells(line) {
  return line.trim().replace(/^\|/, "").replace(/\|$/, "").split(/(?<!\\)\|/).map((c) => c.trim().replace(/\\\|/g, "|"));
}

export function markdown(source) {
  const root = h("div", { class: "md" });
  const lines = String(source || "").replace(/\r\n/g, "\n").split("\n");
  let i = 0;
  const lists = []; // stack of {indent, node}
  let paragraph = null;
  const flush = () => { paragraph = null; };
  const closeLists = () => { lists.length = 0; };

  while (i < lines.length) {
    const line = lines[i].trimEnd();
    if (/^```/.test(line)) {
      const body = [];
      i += 1;
      while (i < lines.length && !/^```/.test(lines[i])) body.push(lines[i++]);
      i += 1;
      flush(); closeLists();
      root.append(h("pre", { tabindex: "0" }, h("code", {}, body.join("\n"))));
      continue;
    }
    if (!line.trim()) { flush(); closeLists(); i += 1; continue; }
    const heading = /^(#{1,4})\s+(.*)$/.exec(line);
    if (heading) {
      flush(); closeLists();
      root.append(h(`h${heading[1].length}`, {}, inline(heading[2])));
      i += 1;
      continue;
    }
    if (/^\s*\|/.test(line)) {
      flush(); closeLists();
      const rows = [];
      while (i < lines.length && /^\s*\|/.test(lines[i])) rows.push(cells(lines[i++]));
      const body = rows.filter((row) => !row.every((c) => /^:?-{2,}:?$/.test(c)));
      if (body.length) {
        root.append(h("table", {},
          h("thead", {}, h("tr", {}, body[0].map((c) => h("th", { scope: "col" }, inline(c))))),
          h("tbody", {}, body.slice(1).map((row) => h("tr", {}, row.map((c) => h("td", {}, inline(c))))))));
      }
      continue;
    }
    if (/^>\s?/.test(line)) {
      flush(); closeLists();
      const body = [];
      while (i < lines.length && /^>\s?/.test(lines[i])) body.push(lines[i++].replace(/^>\s?/, ""));
      root.append(h("blockquote", {}, inline(body.join(" "))));
      continue;
    }
    const item = /^(\s*)([-*]|\d+[.)])\s+(.*)$/.exec(line);
    if (item) {
      flush();
      const indent = item[1].length;
      const ordered = /\d/.test(item[2]);
      while (lists.length && lists[lists.length - 1].indent > indent) lists.pop();
      let current = lists[lists.length - 1];
      if (!current || current.indent < indent) {
        const node = h(ordered ? "ol" : "ul");
        const parent = current ? current.node.lastElementChild || current.node : root;
        parent.append(node);
        current = { indent, node };
        lists.push(current);
      }
      current.node.append(h("li", {}, inline(item[3])));
      i += 1;
      continue;
    }
    if (/^(-{3,}|\*{3,})$/.test(line.trim())) { flush(); closeLists(); root.append(h("hr")); i += 1; continue; }
    closeLists();
    if (paragraph) paragraph.append(" ", ...inline(line.trim()));
    else { paragraph = h("p", {}, inline(line.trim())); root.append(paragraph); }
    i += 1;
  }
  return root;
}
