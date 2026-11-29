// Strings and formatters. Dictionaries are flat JSON: i18n/pl.json and i18n/en.json with the
// same keys (tests/unit/test_web_static.py checks parity and that used keys exist).

const state = { lang: "pl", dict: {}, fallback: {} };
const LOCALE = { pl: "pl-PL", en: "en-GB" };

async function fetchDict(lang) {
  const response = await fetch(`/static/i18n/${lang}.json`);
  if (!response.ok) throw new Error(`i18n ${lang}: ${response.status}`);
  return response.json();
}

export async function setLang(lang) {
  const next = lang === "en" ? "en" : "pl";
  state.dict = await fetchDict(next);
  if (!Object.keys(state.fallback).length) state.fallback = next === "pl" ? state.dict : await fetchDict("pl");
  state.lang = next;
  document.documentElement.lang = next;
}

export const lang = () => state.lang;

function fill(text, vars) {
  return vars ? text.replace(/\{(\w+)\}/g, (m, k) => (k in vars ? String(vars[k]) : m)) : text;
}

/** Translate a literal key: t("ledger.title"), optionally with {name} variables. */
export function t(key, vars) {
  const text = state.dict[key] ?? state.fallback[key];
  if (text === undefined) return key;
  return fill(text, vars);
}

/** Is there a translation for this key? (to fall back to the server's own text when not) */
export function has(key) {
  return (state.dict[key] ?? state.fallback[key]) !== undefined;
}

/** Translate an enumerated value: tk("verdict", "supported") -> key "verdict.supported".
 *  An unknown value is shown as is (data may be newer than the UI). Optional {name} variables. */
export function tk(prefix, value, vars) {
  const key = `${prefix}.${value}`;
  const text = state.dict[key] ?? state.fallback[key];
  return text === undefined ? String(value ?? "") : fill(text, vars);
}

/** Plural: tn("n.missions", 3) picks n.missions.one|few|many|other by the language's rules. */
export function tn(key, n) {
  const rule = new Intl.PluralRules(LOCALE[state.lang]).select(n);
  const text = state.dict[`${key}.${rule}`] ?? state.dict[`${key}.other`] ?? state.fallback[`${key}.other`] ?? key;
  return fill(text, { n: fmt.num(n) });
}

function date(value) {
  if (!value) return null;
  const d = value instanceof Date ? value : new Date(value);
  return Number.isNaN(d.getTime()) ? null : d;
}

const pad = (n) => String(n).padStart(2, "0");

// Display zone of every timestamp: UTC by default (logs and the SIEM are UTC), or the browser's
// local zone with its offset shown. One switch (the top bar); all formatting goes through here.
const zone = { mode: "utc" };

export function setTimeZone(mode) {
  zone.mode = mode === "local" ? "local" : "utc";
}

export const timeZone = () => zone.mode;

/** Calendar fields of a date in the display zone. */
function fields(d) {
  return zone.mode === "local"
    ? { y: d.getFullYear(), mo: d.getMonth() + 1, d: d.getDate(), h: d.getHours(), mi: d.getMinutes(), s: d.getSeconds() }
    : { y: d.getUTCFullYear(), mo: d.getUTCMonth() + 1, d: d.getUTCDate(), h: d.getUTCHours(), mi: d.getUTCMinutes(), s: d.getUTCSeconds() };
}

/** "UTC", or the local offset at that moment: "+01:00". */
function zoneTag(d) {
  if (zone.mode !== "local") return "UTC";
  const minutes = -d.getTimezoneOffset();
  const sign = minutes < 0 ? "-" : "+";
  return `${sign}${pad(Math.floor(Math.abs(minutes) / 60))}:${pad(Math.abs(minutes) % 60)}`;
}

export const fmt = {
  num(n) {
    return n === null || n === undefined ? "–" : new Intl.NumberFormat(LOCALE[state.lang]).format(n);
  },
  compact(n) {
    if (n === null || n === undefined) return "–";
    return new Intl.NumberFormat(LOCALE[state.lang], { notation: "compact", maximumFractionDigits: 1 }).format(n);
  },
  pct(ratio, digits = 0) {
    if (ratio === null || ratio === undefined) return "–";
    return new Intl.NumberFormat(LOCALE[state.lang], { style: "percent", maximumFractionDigits: digits }).format(ratio);
  },
  /** 2026-11-26 19:16:05 UTC: sortable, unambiguous, same width in every row. */
  dt(value) {
    const d = date(value);
    if (!d) return "–";
    const f = fields(d);
    return `${f.y}-${pad(f.mo)}-${pad(f.d)} ${pad(f.h)}:${pad(f.mi)}:${pad(f.s)} ${zoneTag(d)}`;
  },
  day(value) {
    const d = date(value);
    if (!d) return "–";
    const f = fields(d);
    return `${f.y}-${pad(f.mo)}-${pad(f.d)}`;
  },
  time(value) {
    const d = date(value);
    if (!d) return "–";
    const f = fields(d);
    return `${pad(f.h)}:${pad(f.mi)}:${pad(f.s)} ${zoneTag(d)}`;
  },
  /** YYYYMMDD-HHMM in the display zone. The quick-operation name uses it, so the digits
   *  match the clock the rest of the UI shows. */
  stamp(value) {
    const d = date(value);
    if (!d) return "";
    const f = fields(d);
    return `${f.y}${pad(f.mo)}${pad(f.d)}-${pad(f.h)}${pad(f.mi)}`;
  },
  /** Short date and minute, for dense tables: 11-26 19:16 UTC. */
  short(value) {
    const d = date(value);
    if (!d) return "–";
    const f = fields(d);
    return `${pad(f.mo)}-${pad(f.d)} ${pad(f.h)}:${pad(f.mi)} ${zoneTag(d)}`;
  },
  iso(value) {
    const d = date(value);
    return d ? d.toISOString() : "";
  },
  /** Name of the display zone for labels next to datetime inputs: "UTC" or "+01:00". */
  zone() {
    return zoneTag(new Date());
  },
  /** Value of a datetime-local input for a moment, written in the display zone. */
  toInput(value) {
    const d = date(value);
    if (!d) return "";
    const f = fields(d);
    return `${f.y}-${pad(f.mo)}-${pad(f.d)}T${pad(f.h)}:${pad(f.mi)}`;
  },
  /** The moment a datetime-local input value means, read in the display zone (null if empty). */
  fromInput(text) {
    const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})/.exec(String(text || ""));
    if (!m) return null;
    const [y, mo, d, h, mi] = m.slice(1).map(Number);
    return zone.mode === "local" ? new Date(y, mo - 1, d, h, mi) : new Date(Date.UTC(y, mo - 1, d, h, mi));
  },
  rel(value) {
    const d = date(value);
    if (!d) return "–";
    const seconds = Math.round((d.getTime() - Date.now()) / 1000);
    const rtf = new Intl.RelativeTimeFormat(LOCALE[state.lang], { numeric: "auto", style: "short" });
    const abs = Math.abs(seconds);
    if (abs < 60) return rtf.format(seconds, "second");
    if (abs < 3600) return rtf.format(Math.round(seconds / 60), "minute");
    if (abs < 86400) return rtf.format(Math.round(seconds / 3600), "hour");
    return rtf.format(Math.round(seconds / 86400), "day");
  },
  ms(value) {
    if (value === null || value === undefined) return "–";
    if (value < 1000) return `${value} ms`;
    if (value < 60000) return `${(value / 1000).toFixed(1)} s`;
    return `${Math.floor(value / 60000)} min ${Math.round((value % 60000) / 1000)} s`;
  },
  window(from, to) {
    return `${fmt.short(from)} → ${fmt.short(to)}`;
  },
};
