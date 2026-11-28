// Browser preferences, best effort: storage may be blocked, full or absent (private window,
// cleared site data), and every screen must render the same without it.

export function read(key, fallback = null) {
  try {
    return localStorage.getItem(`ogar-${key}`) ?? fallback;
  } catch {
    return fallback;
  }
}

export function write(key, value) {
  try {
    if (value === null || value === undefined) localStorage.removeItem(`ogar-${key}`);
    else localStorage.setItem(`ogar-${key}`, String(value));
  } catch {
    /* preferences are best effort */
  }
}
