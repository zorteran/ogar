// Hash routing: every object on screen has an address (docs/UX.md, section 3).
//   #/                         operations
//   #/o/<op>                   dashboard
//   #/o/<op>/<screen>          missions | ledger | actions | detections | coverage | ...
//   #/o/<op>/m/<mission id>    mission
// Query parameters carry filters, the open tab and the object shown in the drawer.

export function parse(hash = location.hash) {
  const raw = hash.replace(/^#\/?/, "");
  const [pathPart, queryPart = ""] = raw.split("?");
  const path = pathPart.split("/").filter(Boolean).map(decodeURIComponent);
  const query = Object.fromEntries(new URLSearchParams(queryPart));
  return { path, query };
}

export function href(path, query) {
  const parts = (Array.isArray(path) ? path : [path]).filter((p) => p !== null && p !== undefined && p !== "");
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(query || {})) {
    if (value !== null && value !== undefined && value !== "" && value !== false) params.set(key, String(value));
  }
  const qs = params.toString();
  return `#/${parts.map(encodeURIComponent).join("/")}${qs ? `?${qs}` : ""}`;
}

export function go(path, query, replace = false) {
  const target = href(path, query);
  if (target === location.hash) return;
  if (replace) history.replaceState(null, "", target);
  else history.pushState(null, "", target);
  window.dispatchEvent(new HashChangeEvent("hashchange"));
}

/** Merge a patch into the current query (null removes a key). */
export function patchQuery(patch, replace = true) {
  const { path, query } = parse();
  const next = { ...query };
  for (const [key, value] of Object.entries(patch)) {
    if (value === null || value === undefined || value === "" || value === false) delete next[key];
    else next[key] = String(value);
  }
  go(path, next, replace);
}

export function hrefWith(patch) {
  const { path, query } = parse();
  const next = { ...query };
  for (const [key, value] of Object.entries(patch)) {
    if (value === null || value === undefined || value === "") delete next[key];
    else next[key] = String(value);
  }
  return href(path, next);
}
