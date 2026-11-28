// The only place that talks HTTP, and only to this application's own origin (air-gap).

import { emit } from "./bus.js";

const TOKEN_KEY = "ogar-token";
const cache = new Map(); // path -> {at, promise}
let askToken = null; // set by the shell: () => Promise<string|null>
let offline = false;

export class ApiError extends Error {
  constructor(status, problem, path) {
    const detail = typeof problem === "object" && problem !== null ? problem.detail : problem;
    super(detail || `HTTP ${status}`);
    this.status = status;
    this.detail = detail;
    this.code = typeof problem === "object" && problem !== null ? problem.code || null : null; // machine-readable: the UI translates it
    this.body = typeof problem === "object" && problem !== null ? problem.body || null : null; // the whole error object (blockers, counts)
    this.path = path;
  }
}

export function onTokenNeeded(fn) {
  askToken = fn;
}

function token() {
  try {
    return sessionStorage.getItem(TOKEN_KEY);
  } catch {
    return null;
  }
}

export function setToken(value) {
  try {
    if (value) sessionStorage.setItem(TOKEN_KEY, value);
    else sessionStorage.removeItem(TOKEN_KEY);
  } catch {
    /* storage unavailable: the token lives for this request only */
  }
}

export const hasToken = () => Boolean(token());

/** Sign in with a local or directory account. Plain fetch: a 401 here is a wrong password,
 *  not a reason to open the sign-in dialog again. Resolves to {token, user, role, ...}. */
export async function login(username, password) {
  let response;
  try {
    response = await fetch("/api/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, password }),
    });
  } catch {
    setOffline(true);
    throw new ApiError(0, "", "/api/login");
  }
  setOffline(false);
  if (!response.ok) throw new ApiError(response.status, await detailOf(response), "/api/login");
  return response.json();
}

/** End the session on the server (best effort) and forget the stored token. */
export async function logout() {
  try {
    await fetch("/api/logout", { method: "POST", headers: headers() });
  } catch {
    /* the server is unreachable: the token is forgotten here anyway */
  }
  setToken(null);
  cache.clear();
}

function headers(extra) {
  const out = { ...(extra || {}) };
  const value = token();
  if (value) out.Authorization = `Bearer ${value}`;
  return out;
}

function setOffline(value) {
  if (offline === value) return;
  offline = value;
  emit("net", { offline });
}

export const isOffline = () => offline;

/** {detail, code} of an error response; ``code`` is set when the API names the failure. */
async function detailOf(response) {
  const text = await response.text();
  try {
    const body = JSON.parse(text);
    const code = typeof body.code === "string" ? body.code : null;
    if (typeof body.detail === "string") return { detail: body.detail, code, body };
    if (Array.isArray(body.detail)) return { detail: body.detail.map((d) => `${(d.loc || []).slice(1).join(".")}: ${d.msg}`).join("; "), code, body };
  } catch {
    /* not JSON */
  }
  return { detail: text.slice(0, 500), code: null };
}

async function request(path, options = {}, retried = false) {
  let response;
  try {
    response = await fetch(path, { ...options, headers: headers(options.headers) });
  } catch (error) {
    if (error.name === "AbortError") throw error;
    setOffline(true);
    throw new ApiError(0, "", path);
  }
  setOffline(false);
  if (response.status === 401 && !retried && askToken) {
    const value = await askToken();
    if (value) {
      setToken(value.trim());
      return request(path, options, true);
    }
  }
  if (!response.ok) throw new ApiError(response.status, await detailOf(response), path);
  return response;
}

async function body(response) {
  const type = response.headers.get("content-type") || "";
  return type.includes("json") ? response.json() : response.text();
}

/** GET with a short shared cache so re-rendering a view does not refetch.
 *  ttl in seconds; 0 = always fetch. */
export function get(path, ttl = 15) {
  const hit = cache.get(path);
  if (hit && ttl > 0 && Date.now() - hit.at < ttl * 1000) return hit.promise;
  const promise = request(path).then(body);
  cache.set(path, { at: Date.now(), promise });
  promise.catch(() => {
    if (cache.get(path)?.promise === promise) cache.delete(path);
  });
  return promise;
}

/** Last successfully loaded value for a path, if any (to keep stale data on screen). */
export function invalidate(prefix = "") {
  for (const key of [...cache.keys()]) if (key.startsWith(prefix)) cache.delete(key);
}

export async function post(path, payload) {
  const response = await request(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload ?? {}),
  });
  return body(response);
}

export async function put(path, payload) {
  const response = await request(path, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload ?? {}),
  });
  return body(response);
}

export async function del(path) {
  const response = await request(path, { method: "DELETE" });
  return body(response);
}

/** POST a plain-text body (the text of an uploaded file). */
export async function postText(path, text) {
  const response = await request(path, { method: "POST", headers: { "Content-Type": "text/plain" }, body: text });
  return body(response);
}

export async function blob(path) {
  return (await request(path)).blob();
}

/** Server-sent events over fetch (EventSource cannot send an Authorization header).
 *  Reconnects with the last seen id until the signal aborts. */
export async function stream(path, onEvent, signal) {
  let last = 0;
  let wait = 1000;
  while (!signal.aborted) {
    try {
      const sep = path.includes("?") ? "&" : "?";
      const response = await request(`${path}${sep}after=${last}`, { headers: { Accept: "text/event-stream" }, signal });
      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";
      wait = 1000;
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        let cut;
        while ((cut = buffer.indexOf("\n\n")) >= 0) {
          const frame = buffer.slice(0, cut);
          buffer = buffer.slice(cut + 2);
          const data = frame.split("\n").find((line) => line.startsWith("data: "));
          if (!data) continue;
          const event = JSON.parse(data.slice(6));
          last = Math.max(last, event.id || 0);
          onEvent(event);
        }
      }
    } catch (error) {
      if (signal.aborted || error.name === "AbortError") return;
      if (error instanceof ApiError && error.status >= 400 && error.status < 500) return;
    }
    await new Promise((resolve) => setTimeout(resolve, wait));
    wait = Math.min(wait * 2, 15000);
  }
}

/** While offline, probe /healthz until the API answers again. */
export function watchConnection() {
  setInterval(async () => {
    if (!offline) return;
    try {
      const response = await fetch("/healthz");
      if (response.ok) setOffline(false);
    } catch {
      /* still offline */
    }
  }, 4000);
}
